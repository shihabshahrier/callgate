//! Append-only journal: idempotency, replay, receipts and store backends
//! (docs/architecture/data.md, "Journal"; JRN-001).
//!
//! The call path never waits for the store: [`Journal::run_started`],
//! [`Journal::call`], [`Journal::result`] and [`Journal::run_finished`] put
//! their record on a bounded queue and return; one writer task builds the
//! entries (hash chain, hashes, redaction) and appends them in batches. The
//! queue never drops a record. When it is full, those methods wait for a slot
//! asynchronously, so no runtime thread ever blocks and the writer always
//! gets to run; each such wait is counted ([`Journal::queue_waits`]) and
//! logged as a rate-limited warning.
//!
//! The only synchronous record is the gate's decision ([`DecisionLog`]): it
//! goes through the same queue, so it follows the call records queued before
//! it in its run's chain, and `record` returns only once it is stored.
//!
//! Per call the order is fixed: the call record (queued before
//! `Gate::check`), the decision, then after dispatch the result record. Each
//! call record admits one decision about the same tool and arguments; a
//! decision with no such call record before it is refused, not stored.
//!
//! A refused decision, a store error, or a store operation that does not
//! finish within [`JournalConfig::write_timeout`] marks the run
//! `journal_error` ([`Journal::ensure_writable`]): no audit, no action.

mod approvals;
mod chain;
pub mod checkpoint;
mod conversations;
mod format;
mod grants;
pub mod hold;
mod observed;
mod pending;
mod results;
mod store;
mod suspended;
mod task;

pub use approvals::{
    ApprovalItem, ApprovalRow, ApprovalState, ApprovalStore, GrantExpiry, Unreadable,
    UnreadableRequest,
};

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use callgate_gate::approvals::{BoundArgs, Taint};
use callgate_gate::{
    ArgsHash, Decision, DecisionLog, LogError, args_hash, args_mac, canonical_json,
};
use callgate_policy::Caller;
use callgate_policy::labels::LabelUse;
use callgate_proto::clock::{Clock, now_ms};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Map, Value, json};
use sha2::Sha256;
use tokio::sync::{Notify, Semaphore, oneshot};

pub use chain::{ChainError, ChainFault, is_grant_id, render, verify_chain};
pub use checkpoint::{
    CHECKPOINT_FRAMES, CHECKPOINT_QUIET, PAST_B_WARN, TASK_LATE, WAL_BOUND, WAL_CLOSE_AT,
    WAL_FILE_LIMIT, WalCounts,
};
pub use conversations::{
    ConversationDenials, ConversationRead, Conversations, KEPT_REFUSED, PlanCount, alive_after,
    touch_margin_ms,
};
pub use format::STORE_FORMAT;
pub use grants::{
    GrantRow, GrantStore, GrantsRead, MALFORMED_GRANT, Reseal, RevokeSeal, Revoked, Sealing,
};
pub use observed::{ObservedSalt, ObservedTypes, ObservedUpdate};
pub use pending::{PendingKind, PendingTool, PendingTools};
pub use results::{
    MAX_RESULT_BYTES, RESULT_KEY_SECRET, ResultError, ResultKey, STUBS_SEQUENCE, SealedResult,
};
use task::{Ended, Watched};

pub use store::{
    CheckedEntries, CounterCharge, CounterState, Counters, DEFAULT_WALL_MS, DecodedEntries,
    Durability, EntryText, GRACE_MS, JournalReader, MemoryStore, PauseSeen, RunEntries, RunQuery,
    RunRow, SqliteStore, Store, StoreError, StoredApproval, UNDECODABLE_HASH, store_privacy,
    wal_path,
};
pub use suspended::{
    AlsoWaits, Claim, ConversationRun, Held, LEASE_GRACE_MS, MAX_JOIN_CANDIDATES, MAX_JOINS_SHOWN,
    MAX_STATE_BYTES, OwnRow, Proven, SuspendedJoin, SuspendedRow, SuspendedScript, SuspendedStore,
};
pub use task::TaskEnd;

use chain::{entry_hash, hex, hex_sha256};

/// What redaction leaves in place of a value.
pub const REDACTED: &str = "[redacted]";

/// Default of [`JournalConfig::queue_capacity`] (`[journal] queue_capacity`).
pub const DEFAULT_QUEUE_CAPACITY: usize = 10_000;
/// Bounds of [`JournalConfig::queue_capacity`].
const QUEUE_CAPACITY_RANGE: (usize, usize) = (100, 1_000_000);

/// Default of [`JournalConfig::write_timeout`] (`[journal] write_timeout`).
pub const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// The most runs whose chain state (next index, last hash) the writer keeps
/// between writes (#393). Past it the cache is cleared after a write, and
/// each run's head is read from the store again at its next record.
const MAX_CHAINS: usize = 4_096;

/// Bounds of [`JournalConfig::write_timeout`].
const WRITE_TIMEOUT_RANGE: (Duration, Duration) =
    (Duration::from_secs(1), Duration::from_secs(10 * 60));

/// Most bytes of a script `run_started` stores (#131): the same cap as a
/// script's shown output (`output_kb` at most), and the largest script
/// `execute_code` takes (#486), one constant so the two cannot drift. A
/// longer one, which only a refused script or a store from before the cap
/// holds, is cut on a character boundary and marked; its `script_hash` is
/// of the whole.
pub use callgate_proto::MAX_SCRIPT_BYTES;

/// Recorded results up to this size are sealed on the caller's task; a
/// larger one is sealed on a blocking thread, so no async thread spends long
/// on it.
const SEAL_INLINE_BYTES: usize = 64 * 1024;

/// At most one full-queue warning per this interval.
const QUEUE_WARNING_INTERVAL: Duration = Duration::from_secs(10);

/// At most one error event per this interval for records written on the
/// defensive no-MAC-key path (#70). The records after the last event are
/// said by the next one, so a last burst stays unsaid until a record comes
/// after the interval; the counter has them, as for the full-queue warning.
const NO_MAC_KEY_ERROR_INTERVAL: Duration = Duration::from_secs(60);

// --- records ---------------------------------------------------------------------

/// A run starts.
#[derive(Debug, Clone)]
pub struct RunRecord {
    run_id: String,
    language: Option<String>,
    script: Option<String>,
    tier: Option<u8>,
    wall_ms: Option<u64>,
    user: Option<String>,
    mode: Option<String>,
    client: Option<String>,
    conversation: Option<String>,
    plan_skipped: Option<String>,
    replay: Option<ReplayFacts>,
}

/// What a replay needs to start a script run again, beside its script and
/// its stubs (JRN-005, item 1 and OQ1 on #222): the seed and clock the
/// worker got, the SHA-256 of its stubs, and every limit in effect beside
/// `wall_ms`. `run_started` holds them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayFacts {
    /// The seed the worker's randomness started from.
    pub seed: u64,
    /// The worker's clock at the run's start, ms since the Unix epoch.
    pub clock_ms: u64,
    /// The SHA-256 of the run's stubs, as the result store keeps them.
    pub stubs_hash: [u8; 32],
    /// `[execute.limits] cpu_ms`.
    pub cpu_ms: u64,
    /// `[execute.limits] memory_mb`.
    pub memory_mb: u64,
    /// `[execute.limits] output_kb`.
    pub output_kb: u64,
    /// `[execute.limits] recursion`.
    pub recursion: u32,
    /// `[limits] calls_per_run`.
    pub calls_per_run: u32,
}

impl RunRecord {
    /// Run `run_id`, executing `language`.
    pub fn new(run_id: impl Into<String>, language: impl Into<String>) -> Self {
        Self {
            language: Some(language.into()),
            ..Self::without_script(run_id)
        }
    }

    /// Run `run_id`, which runs no script: one direct or passthrough call
    /// (#36). Its `language` is `null`.
    pub fn without_script(run_id: impl Into<String>) -> Self {
        Self {
            run_id: run_id.into(),
            language: None,
            script: None,
            tier: None,
            wall_ms: None,
            user: None,
            mode: None,
            client: None,
            conversation: None,
            plan_skipped: None,
            replay: None,
        }
    }

    /// The script the run executes. It is stored redacted (CRD-003), at most
    /// [`MAX_SCRIPT_BYTES`] of it, with `script_hash`, the SHA-256 of the
    /// whole redacted text, so no hash of a secret in it is ever stored. A
    /// longer script is cut and marked `script_truncated`, with its
    /// redacted length in `script_bytes`.
    pub fn script(mut self, script: impl Into<String>) -> Self {
        self.script = Some(script.into());
        self
    }

    /// The isolation tier the script runs in (EXE-002: 0 to 2).
    pub fn tier(mut self, tier: u8) -> Self {
        self.tier = Some(tier);
        self
    }

    /// The longest the run may take: a script's `wall_ms`, or a call's
    /// server timeout. A reader tells a run still running from one cut off
    /// by it (JRN-002).
    pub fn wall_ms(mut self, wall_ms: u64) -> Self {
        self.wall_ms = Some(wall_ms);
        self
    }

    /// The user the run acts for.
    pub fn user(mut self, user: impl Into<String>) -> Self {
        self.user = Some(user.into());
        self
    }

    /// How the run was started: `code`, `direct` or `passthrough`.
    pub fn mode(mut self, mode: impl Into<String>) -> Self {
        self.mode = Some(mode.into());
        self
    }

    /// The MCP client that started the run, by the name it gave.
    pub fn client(mut self, client: impl Into<String>) -> Self {
        self.client = Some(client.into());
        self
    }

    /// The conversation the run belongs to.
    pub fn conversation(mut self, conversation_id: impl Into<String>) -> Self {
        self.conversation = Some(conversation_id.into());
        self
    }

    /// A script's plan preview (APP-001) was skipped, and why: `no_channel`
    /// when no approval channel is configured (ruling on #213). Stored as
    /// `plan: {"state": "skipped", "cause": <cause>}`.
    pub fn plan_skipped(mut self, cause: impl Into<String>) -> Self {
        self.plan_skipped = Some(cause.into());
        self
    }

    /// What a replay of the script needs beside it (JRN-005).
    pub fn replay(mut self, facts: ReplayFacts) -> Self {
        self.replay = Some(facts);
        self
    }
}

/// A tool call, before its decision.
#[derive(Debug, Clone)]
pub struct CallRecord {
    run_id: String,
    sequence: u64,
    tool: String,
    arguments: Value,
    caller: Option<Caller>,
}

impl CallRecord {
    /// Call number `sequence` of `run_id`, to `tool` (`server.tool`).
    pub fn new(
        run_id: impl Into<String>,
        sequence: u64,
        tool: impl Into<String>,
        arguments: Value,
    ) -> Self {
        Self {
            run_id: run_id.into(),
            sequence,
            tool: tool.into(),
            arguments,
            caller: None,
        }
    }

    /// Who made the call: `direct` or `code`.
    pub fn caller(mut self, caller: Caller) -> Self {
        self.caller = Some(caller);
        self
    }
}

/// Longest tool name a [`RejectedCall`] keeps, in characters.
pub const MAX_REJECTED_TOOL_CHARS: usize = 256;

/// A tool call refused before the gate, because it names no tool that is
/// offered (`unknown_tool`) or the tool could not be looked up (#74). It
/// admits no decision: nothing was decided and nothing dispatched. Its
/// arguments are not stored, only their hash, or their MAC when redaction
/// applies. Probing for tools is an attack signal (threat model A3), so the
/// attempt is still recorded.
#[derive(Debug, Clone)]
pub struct RejectedCall {
    run_id: String,
    sequence: u64,
    tool: String,
    caller: Caller,
    code: String,
    arguments: Value,
    violation: Option<String>,
    reason: Option<String>,
}

impl RejectedCall {
    /// Call number `sequence` of `run_id`, to `tool` as the client named it,
    /// refused with `code`. The name is the client's: control characters
    /// are dropped, and when it is stored it is redacted, then cut at 256
    /// characters, ending with `…` (#146).
    pub fn new(
        run_id: impl Into<String>,
        sequence: u64,
        tool: &str,
        arguments: Value,
        code: impl Into<String>,
    ) -> Self {
        let kept: String = tool.chars().filter(|c| !c.is_control()).collect();
        Self {
            run_id: run_id.into(),
            sequence,
            tool: kept,
            caller: Caller::Direct,
            code: code.into(),
            arguments,
            violation: None,
            reason: None,
        }
    }

    /// Who made the call (default: [`Caller::Direct`]).
    pub fn caller(mut self, caller: Caller) -> Self {
        self.caller = caller;
        self
    }

    /// How the worker that sent the call broke the sandbox protocol
    /// (`unknown_name`, `bad_seq`, `oversized` or `malformed`), for a call
    /// refused with `protocol_violation`.
    pub fn violation(mut self, kind: impl Into<String>) -> Self {
        self.violation = Some(kind.into());
        self
    }

    /// What the call was checked against when it was refused: `schema` for
    /// arguments its tool's input schema refuses, or a schema that does not
    /// compile (#113).
    pub fn reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }
}

/// How a call ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallStatus {
    /// The tool returned a result.
    Ok,
    /// The tool returned an error.
    ToolError,
    /// The call did not complete (timeout, transport failure, ...).
    Failed,
    /// The run ended while the call was in flight (its wall time ran out):
    /// no result was received, and a late one is never recorded.
    Abandoned,
    /// A resume found the call sent and its result never recorded (a crash
    /// in between): what it did is unknown, and it is never sent again
    /// (JRN-004).
    Unknown,
}

impl CallStatus {
    /// `ok`, `tool_error`, `failed`, `abandoned` or `unknown`, as the
    /// journal records it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::ToolError => "tool_error",
            Self::Failed => "failed",
            Self::Abandoned => "abandoned",
            Self::Unknown => "unknown",
        }
    }
}

/// The causes callgate itself names for a `server_unavailable` (errors.md,
/// `server_unavailable`): the only values a result record's `cause` takes,
/// never a server's text (condition 1 of the architect's answer on item 2
/// of #396).
pub const SERVER_UNAVAILABLE_CAUSES: [&str; 6] = [
    "listing_changed",
    "listing_too_large",
    "message_too_large",
    "not_allowed",
    "not_sent_in_time",
    "stopping",
];

/// The result of a call.
#[derive(Debug, Clone)]
pub struct ResultRecord {
    run_id: String,
    sequence: u64,
    status: CallStatus,
    result: Value,
    labels_added: Vec<String>,
    duration_ms: Option<u64>,
    /// Why the call was abandoned, for [`CallStatus::Abandoned`].
    reason: Option<String>,
    /// The model-facing code of a call that did not succeed.
    error_code: Option<String>,
    /// Why a `server_unavailable` call was not made, from
    /// [`SERVER_UNAVAILABLE_CAUSES`].
    cause: Option<&'static str>,
    /// The result's canonical JSON, when the caller computed it already.
    canonical: Option<String>,
    /// How the result was cut for the client (DAT-002): `{"handle",
    /// "total_bytes", "returned_bytes"}`, never the cut content.
    truncated: Option<Value>,
    /// What stands for a result a script could not be given (EXE-001,
    /// #788): `{"depth", "limit"}`.
    too_deep: Option<Value>,
}

impl ResultRecord {
    /// The result of call `sequence` of `run_id`.
    pub fn new(
        run_id: impl Into<String>,
        sequence: u64,
        status: CallStatus,
        result: Value,
    ) -> Self {
        Self {
            run_id: run_id.into(),
            sequence,
            status,
            result,
            labels_added: Vec::new(),
            duration_ms: None,
            reason: None,
            error_code: None,
            cause: None,
            canonical: None,
            truncated: None,
            too_deep: None,
        }
    }

    /// The end of call `sequence` of `run_id`, abandoned in flight for
    /// `reason` (`run_wall_time`): it has no result, so no size, hash or
    /// MAC (decision on #107).
    pub fn abandoned(run_id: impl Into<String>, sequence: u64, reason: impl Into<String>) -> Self {
        Self {
            reason: Some(reason.into()),
            ..Self::new(run_id, sequence, CallStatus::Abandoned, Value::Null)
        }
    }

    /// The end of call `sequence` of `run_id`, which a resume found sent
    /// with no recorded result (data.md, "Idempotency"): status `unknown`
    /// and code `unknown_outcome`, with no size, hash or MAC, since there is
    /// no result. The run stops; the call is never sent again.
    pub fn unknown_outcome(run_id: impl Into<String>, sequence: u64) -> Self {
        Self {
            error_code: Some("unknown_outcome".to_owned()),
            ..Self::new(run_id, sequence, CallStatus::Unknown, Value::Null)
        }
    }

    /// Source labels the result added to the run's taint.
    pub fn labels_added(mut self, labels: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.labels_added = labels.into_iter().map(Into::into).collect();
        self
    }

    /// How long the call took.
    pub fn duration_ms(mut self, duration_ms: u64) -> Self {
        self.duration_ms = Some(duration_ms);
        self
    }

    /// The model-facing code (DX-002) of a call that did not succeed, such
    /// as `tool_error` or `server_unavailable`.
    pub fn error_code(mut self, code: impl Into<String>) -> Self {
        self.error_code = Some(code.into());
        self
    }

    /// Why a `server_unavailable` call failed, as its error's
    /// `details.cause` names it (item 2 of the architect's read of #396 at
    /// `e838de3c`, and its answer (a)): kept only when it is one of
    /// [`SERVER_UNAVAILABLE_CAUSES`], and written only beside the code
    /// `server_unavailable`. A resume reads an `allow` whose result is
    /// `failed` with cause `stopping` as a call not sent.
    pub fn cause(mut self, cause: &str) -> Self {
        self.cause = SERVER_UNAVAILABLE_CAUSES
            .iter()
            .find(|known| **known == cause)
            .copied();
        self
    }

    /// The result's canonical JSON (`callgate_gate::canonical_json` of
    /// it), when the caller has computed it already: the record's size,
    /// hash or MAC is taken from it, so a result is serialized once per
    /// call (finding 3 of the review of #252). Without it the writer
    /// computes it. It must be the result's own.
    pub fn canonical(mut self, canonical: String) -> Self {
        self.canonical = Some(canonical);
        self
    }

    /// How the result was cut before the client got it (DAT-002; data.md,
    /// "Phase 2 records"): EXE-004's `{"handle", "total_bytes",
    /// "returned_bytes"}`, `handle` `null` when nothing was kept. Sizes and
    /// the handle only: the record never holds the cut content.
    pub fn truncated(mut self, truncated: Value) -> Self {
        self.truncated = Some(truncated);
        self
    }

    /// What stands for a result a script could not be given, though its
    /// call was made (EXE-001, #788; data.md, "Phase 2 records"): `{"depth",
    /// "limit"}`, how deep the value it would have been nests and the
    /// deepest a script is given. Numbers only: the record never holds the
    /// value.
    pub fn too_deep(mut self, too_deep: Value) -> Self {
        self.too_deep = Some(too_deep);
        self
    }
}

/// A run's state, as a `run_state` record gives it (APP-001, APP-006;
/// runtime.md, "Run lifecycle"; data.md, "Phase 2 records"). A run that
/// never asks a person and has no plan preview writes none: its
/// `run_started` and `run_finished` say it all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RunStateKind {
    /// The script's plan is extracted and decided, before any worker
    /// (APP-001).
    Analyzing,
    /// One request for the whole plan waits for a person's answer (APP-001).
    AwaitingPlanApproval,
    /// A worker is executing the script: after a live answer, or on resume.
    Running,
    /// A call waits for a person's answer, the worker held.
    AwaitingCallApproval,
    /// The run is stored and holds no worker.
    Suspended,
}

impl RunStateKind {
    /// `analyzing`, `awaiting_plan_approval`, `running`,
    /// `awaiting_call_approval` or `suspended`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Analyzing => "analyzing",
            Self::AwaitingPlanApproval => "awaiting_plan_approval",
            Self::Running => "running",
            Self::AwaitingCallApproval => "awaiting_call_approval",
            Self::Suspended => "suspended",
        }
    }
}

/// A call of a resumed run answered from its recorded result (JRN-004;
/// data.md, "Idempotency"). Nothing was sent, so it gets no decision (I1
/// counts sent requests), only this record.
#[derive(Debug, Clone)]
pub struct Replayed {
    run_id: String,
    sequence: u64,
    tool: String,
    arguments: Value,
    result: Value,
}

impl Replayed {
    /// Call `sequence` of `run_id`, to `tool` (`server.tool`) with
    /// `arguments`, answered with `result`, its recorded outcome. The record
    /// keeps the call's idempotency key, or the key's MAC when anything in
    /// the arguments is redacted, and the result's hash, or its MAC, never
    /// the arguments or the result.
    pub fn new(
        run_id: impl Into<String>,
        sequence: u64,
        tool: impl Into<String>,
        arguments: Value,
        result: Value,
    ) -> Self {
        Self {
            run_id: run_id.into(),
            sequence,
            tool: tool.into(),
            arguments,
            result,
        }
    }
}

/// How a run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunEnd {
    /// The script finished.
    Done,
    /// The script failed.
    Failed,
    /// The run was denied (for example its plan).
    Denied,
    /// The run's only call was refused before the gate ([`RejectedCall`]).
    Rejected,
}

impl RunEnd {
    fn as_str(self) -> &'static str {
        match self {
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Denied => "denied",
            Self::Rejected => "rejected",
        }
    }
}

/// A run ends.
#[derive(Debug, Clone)]
pub struct RunFinished {
    run_id: String,
    end: RunEnd,
    output_size: Option<u64>,
    output: Option<String>,
    printed_bytes: Option<u64>,
    output_redacted: bool,
    failure: Option<String>,
    limit: Option<String>,
    code: Option<String>,
    cause: Option<String>,
    sequence: Option<u64>,
    approval_id: Option<String>,
}

impl RunFinished {
    /// Run `run_id` ended with `end`.
    pub fn new(run_id: impl Into<String>, end: RunEnd) -> Self {
        Self {
            run_id: run_id.into(),
            end,
            output_size: None,
            output: None,
            printed_bytes: None,
            output_redacted: false,
            failure: None,
            limit: None,
            code: None,
            cause: None,
            sequence: None,
            approval_id: None,
        }
    }

    /// The approval request whose refusal ended the run: a stored run whose
    /// request was denied, or expired with nobody answering (APP-006; A3
    /// and A8 of the review of #280).
    pub fn approval_id(mut self, approval_id: impl Into<String>) -> Self {
        self.approval_id = Some(approval_id.into());
        self
    }

    /// Why, beside the code (data.md, "Phase 2 records"): `replay_diverged`
    /// for a resume whose script made another call than it did the first
    /// time (APP-006).
    pub fn cause(mut self, cause: impl Into<String>) -> Self {
        self.cause = Some(cause.into());
        self
    }

    /// The sequence of the call the run stopped at, beside the code: the
    /// call that diverged, or whose outcome is unknown.
    pub fn sequence(mut self, sequence: u64) -> Self {
        self.sequence = Some(sequence);
        self
    }

    /// What a script printed, as the client was shown it (cut at
    /// `output_kb`). It is stored redacted (CRD-003).
    pub fn output(mut self, output: impl Into<String>) -> Self {
        self.output = Some(output.into());
        self
    }

    /// Bytes of output returned to the model.
    pub fn output_size(mut self, bytes: u64) -> Self {
        self.output_size = Some(bytes);
        self
    }

    /// How many bytes the script printed in all, before `output` was cut
    /// at `output_kb` (JRN-005, OQ3 on #222): a replay compares the output
    /// as shown and this size. Not `output_size`, the answer's size (the
    /// architect's ruling on #277).
    pub fn printed_bytes(mut self, bytes: u64) -> Self {
        self.printed_bytes = Some(bytes);
        self
    }

    /// Redaction changed what the script printed, so `output` is not what a
    /// replay, which loads no secret, would print (JRN-005; F2 of the review
    /// of #277). `callgate replay` refuses such a run.
    pub fn output_redacted(mut self) -> Self {
        self.output_redacted = true;
        self
    }

    /// How the script failed in its worker: `syntax`,
    /// `unsupported_feature`, `runtime` or `limit` (JRN-005; F1 of the
    /// review of #277). A replay matches only a run that ended the same way.
    pub fn failure(mut self, kind: impl Into<String>) -> Self {
        self.failure = Some(kind.into());
        self
    }

    /// The code of a run that did not end `done` (data.md, "Phase 2
    /// records"): such as `journal_error` for a resume refused because the
    /// run's journal does not verify.
    pub fn code(mut self, code: impl Into<String>) -> Self {
        self.code = Some(code.into());
        self
    }

    /// The limit the run hit (`wall_time`, `cpu_time`, `memory`,
    /// `tool_calls`, `output`, `recursion` or `message_size`; EXE-003).
    pub fn limit(mut self, limit: impl Into<String>) -> Self {
        self.limit = Some(limit.into());
        self
    }
}

/// A grant made (APP-004; data.md, "Phase 2 records"): one `grant` record
/// in the run that asked.
#[derive(Debug, Clone, PartialEq)]
pub struct GrantRecord {
    /// The run that asked.
    pub run_id: String,
    /// The grant's id.
    pub grant_id: String,
    /// The one tool it names.
    pub tool: String,
    /// Equalities on top-level arguments (redacted when stored).
    pub constraints: serde_json::Map<String, Value>,
    /// `run` or `conversation`.
    pub scope: String,
    /// When it expires: the expiry sealed into the request's item at the
    /// grant's first make, the same in every record of the grant (APP-004,
    /// the ruling on #449). A run grant has one too, at most a run's wall
    /// time plus one wait for a person after it was given, and it also ends
    /// with its run (R6 of the re-check of #289). `None` only in a record
    /// written before grants had an expiry each.
    pub expires_at_ms: Option<u64>,
    /// Who gave it.
    pub approver: String,
    /// The channel it came through.
    pub channel: String,
    /// The ids of the rules whose ask it answered.
    pub rules: Vec<String>,
    /// When it was made, which its expiry counts from: the record's
    /// `at_ms`.
    pub at_ms: u64,
}

/// A grant revoked (APP-004; data.md, "Phase 2 records"):
/// `grant_revoked`, in a chain of its own keyed by the grant's id, since
/// `callgate grants revoke` writes it from a process that does not write
/// the run's chain. A chain with no `run_started` is no run to `runs`.
#[derive(Debug, Clone, PartialEq)]
pub struct GrantRevoked {
    /// The grant revoked.
    pub grant_id: String,
    /// Who revoked it.
    pub revoker: String,
    /// When.
    pub at_ms: u64,
}

/// A grant row that failed its seal (R7 of the re-check of #289): one
/// `grant_invalid` record in the run whose call read it, with the grant's
/// id as the row names it and nothing else of the row, which a writer to
/// the store made or changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantInvalid {
    /// The run whose call read the row.
    pub run_id: String,
    /// The grant's id as the row names it, bounded by the caller.
    pub grant_id: String,
    /// Whether it is the last such record this process writes (N4 of the
    /// re-check of #289 at `ca1ab657`): later ones are logged only.
    pub capped: bool,
}

/// An approval request, decided or expired (APP-003; data.md, "Phase 2
/// records"): one `approval` record in the run that asked.
#[derive(Debug, Clone, PartialEq)]
pub struct ApprovalRecord {
    /// The run that asked.
    pub run_id: String,
    /// The request's id.
    pub approval_id: String,
    /// `plan` or `call`.
    pub kind: String,
    /// The request as a person saw it (redacted when stored).
    pub text: String,
    /// One per call, or per site of a plan.
    pub items: Vec<ApprovalRecordItem>,
    /// When the request expired or expires, in milliseconds since 1970.
    pub expires_at_ms: u64,
    /// The channel the answer came through, when one did.
    pub channel: Option<String>,
    /// Who answered, when someone did.
    pub approver: Option<String>,
    /// `approved`, `denied` or `expired`. An approval that gives a grant is
    /// `approved`, with a `grant` record beside it.
    pub response: String,
    /// From the request to its answer or expiry, in milliseconds.
    pub latency_ms: u64,
    /// A plan request's counts (APP-001); `None` for a call's.
    pub plan: Option<PlanCounts>,
    /// How many `approval_delivery_failed` records were written for the
    /// request, by channel (#350); empty when none, and then left out.
    pub delivery_failures: std::collections::BTreeMap<String, u32>,
}

/// What a plan request (APP-001) says of the whole script, beside its items
/// (data.md, the `approval` record).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanCounts {
    /// Every call site the extractor found.
    pub sites_total: u64,
    /// The sites shown as items: at most 64 bound and 256 listed (ruling 9
    /// of the review of #288).
    pub sites_shown: u64,
    /// The references to tools it could not follow.
    pub unresolved: u64,
}

/// A plan item's call site (APP-001): where it is, and what the preview
/// made of it, as the request's channels show it (interface.md, "Approval
/// callback"; N4 of the re-check of #288).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteRecord {
    /// 1-based line and column.
    pub line: u64,
    pub column: u64,
    /// `once`, `conditional` or `in loop`.
    pub context: String,
    /// Whether a rule the preview could not decide could change its
    /// verdict.
    pub depends: bool,
    /// Whether approving the plan approves its call.
    pub bound: bool,
    /// Its arguments known only when it runs, named as its arguments are
    /// shown: what tells a dynamic argument's `"dynamic(…)"` from a literal
    /// string of that form.
    pub dynamic: Vec<String>,
    /// Whether every argument is literal.
    pub literal: bool,
    /// Its positional arguments, in order, apart from its keywords
    /// (APP-001, #403): each `{"value", "dynamic"}` as the request shows
    /// it. Recorded only when it has any.
    pub positional: Vec<Value>,
    /// Its `**mapping` arguments, in order, as
    /// [`positional`](Self::positional) says.
    pub mapping: Vec<Value>,
    /// Whether the request showed one of its positions or mappings
    /// redacted, by a path or as a loaded secret (#512): its record says
    /// `redacted: true`, since what it keeps of them is what the request
    /// showed.
    pub redacted: bool,
}

/// Arguments with something to redact, and no journal MAC key to bind
/// them by ([`Journal::bind_arguments`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoMacKey;

impl fmt::Display for NoMacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "the call's arguments hold a redacted value, and there is no journal MAC key to \
             bind them by",
        )
    }
}

impl std::error::Error for NoMacKey {}

/// One item of an [`ApprovalRecord`].
#[derive(Debug, Clone, PartialEq)]
pub struct ApprovalRecordItem {
    /// From 1.
    pub item: u32,
    /// The tool, as `server.tool`.
    pub tool: String,
    /// The call's arguments, as the request showed them: redacted.
    pub arguments: Value,
    /// What the approval bound them by, as the request showed it: their
    /// hash, or their MAC when anything in them is redacted (R7.2 on #241).
    /// The record keeps it as it is and never recomputes it. `None` for a
    /// plan's site whose arguments are not all literal (APP-001).
    pub args: Option<BoundArgs>,
    /// The verdict that asked.
    pub verdict: String,
    /// The rules that matched.
    pub rules: Vec<String>,
    /// For each label of the taint, the call that first added it, and its
    /// run when that is another run of the conversation.
    pub why: Vec<Taint>,
    /// The call's sequence in the run, for a call's request.
    pub sequence: Option<u64>,
    /// A plan item's site (APP-001).
    pub site: Option<SiteRecord>,
}

/// A call site that refused its script at the plan preview (APP-001, #510;
/// data.md, "Phase 2 records"): one `site_refused` record per certain deny
/// or protected path, before the run's end. No worker ran the script, so
/// the site has no call and no `decision`.
#[derive(Debug, Clone, PartialEq)]
pub struct RefusedSite {
    /// The run.
    pub run_id: String,
    /// The tool, as `server.tool`.
    pub tool: String,
    /// The site's arguments, as a plan's request shows them: redacted, a
    /// dynamic one as `"dynamic(<expression text>)"`.
    pub arguments: Value,
    /// Their hash, or their MAC when anything in them is redacted; `None`
    /// for a site whose arguments are not all literal.
    pub args: Option<BoundArgs>,
    /// Why: `denied`, `protected_path` or `arguments_too_costly`.
    pub code: String,
    /// The rules that matched; none for a refusal before the policy.
    pub rules: Vec<String>,
    /// The rule that decided; `None` when no rule allows the call, and for
    /// a refusal before the policy (`protected_path`, `arguments_too_costly`).
    pub rule: Option<String>,
    /// The hash of the policy those rules are in, as a `decision` holds it.
    pub policy_hash: String,
    /// Where the site is, and what the preview made of it.
    pub site: SiteRecord,
    /// On the last record of a script with more such sites than are
    /// recorded, how many were left out.
    pub more: Option<u64>,
}

/// An answer whose token authorized nothing (APP-003, ruling 3 on #215):
/// one `approval_invalid` record in the run that asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalInvalid {
    /// The run that asked.
    pub run_id: String,
    /// The request's id.
    pub approval_id: String,
    /// Why, as `callgate_gate::approvals::Invalid` names it, such as
    /// `wrong_binding`.
    pub reason: String,
}

/// The end of a request whose row cannot be read (#588; data.md, "Phase 2
/// records"): an `approval_invalid` record in place of the `approval` one,
/// which would need what the row held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalUnreadable {
    /// The run that asked, as whoever ends the request knows it: never from
    /// the row.
    pub run_id: String,
    /// The request's id.
    pub approval_id: String,
    /// Why its row cannot be read, the record's `reason`.
    pub why: Unreadable,
    /// The request refused its call, and that denial is counted nowhere:
    /// only the row knew the tool. Recorded as `denial_counted: false`; else
    /// the record has no such field, and says nothing of the count.
    pub denial_uncounted: bool,
}

/// A request a channel could not deliver (APP-005; data.md, "Phase 2
/// records"): one `approval_delivery_failed` record per failed attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryFailed {
    /// The run that asked.
    pub run_id: String,
    /// The request's id.
    pub approval_id: String,
    /// The channel, such as `callback`.
    pub channel: String,
    /// What failed, in callgate's words, such as `status 500`; never the
    /// URL, which a query may give a token.
    pub error: String,
    /// The last record of the request's channel that its bound lets
    /// through (#350: 16 for `mcp`); later failures are logged only.
    pub capped: bool,
}

/// Longest error a [`DeliveryFailed`] keeps, in characters.
const MAX_DELIVERY_ERROR_CHARS: usize = 256;

/// Longest handle an [`OutputRead`] keeps, in characters.
const MAX_HANDLE_CHARS: usize = 128;

/// A script's `callgate.read_output` (EXE-004): a page of an output an
/// earlier run stored. It is a host function, not a call, so it has no
/// decision or result; the record links the reading run to the run that
/// printed the output, for the taint that will follow it (GAT-004). The
/// handle is the script's: control characters are dropped and it is cut at
/// 128 characters, ending with `…`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputRead {
    run_id: String,
    sequence: u64,
    handle: String,
    /// The most bytes the read asked for, when given: what a replay's read
    /// is compared on, with the handle and offset (E3 of the re-review of
    /// #280).
    limit: Option<u64>,
    found: Option<Found>,
}

/// What a read found: the output's run, the byte range returned, and the
/// taint the source run had at its end, which the read added (GAT-004).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Found {
    source_run_id: String,
    offset: u64,
    bytes: u64,
    labels_added: Vec<String>,
}

impl OutputRead {
    /// Run `run_id`'s request `sequence` read `handle`, which named no
    /// output it may read (`unknown_handle`).
    pub fn unknown(run_id: impl Into<String>, sequence: u64, handle: &str) -> Self {
        // Redacted, then cut at 128 characters, when it is stored (#146).
        let kept: String = handle.chars().filter(|c| !c.is_control()).collect();
        Self {
            run_id: run_id.into(),
            sequence,
            handle: kept,
            limit: None,
            found: None,
        }
    }

    /// The read asked for at most `limit` bytes.
    pub fn limit(mut self, limit: u64) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Run `run_id`'s request `sequence` read `bytes` bytes from `offset` of
    /// `handle`, an output of run `source_run_id`.
    pub fn read(
        run_id: impl Into<String>,
        sequence: u64,
        handle: &str,
        source_run_id: impl Into<String>,
        offset: u64,
        bytes: u64,
    ) -> Self {
        Self {
            found: Some(Found {
                source_run_id: source_run_id.into(),
                offset,
                bytes,
                labels_added: Vec::new(),
            }),
            ..Self::unknown(run_id, sequence, handle)
        }
    }

    /// The read added `labels` to the reading run's taint: the source run's
    /// taint at its end (GAT-004, #208 item 4), stored sorted. A read of an
    /// unknown handle adds nothing.
    pub fn labels_added(mut self, labels: impl IntoIterator<Item = impl Into<String>>) -> Self {
        if let Some(found) = &mut self.found {
            let mut labels: Vec<String> = labels.into_iter().map(Into::into).collect();
            labels.sort();
            labels.dedup();
            found.labels_added = labels;
        }
        self
    }
}

// --- entries ---------------------------------------------------------------------

/// One stored journal entry: a record, its place in its run's chain, and the
/// chain hashes.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    /// The run the entry belongs to.
    pub run_id: String,
    /// Position in the run's chain, from 0.
    pub index: u64,
    /// What the entry records.
    pub kind: EntryKind,
    /// The record's fields.
    pub data: Value,
    /// The previous entry's hash; `None` for the first entry.
    pub prev_hash: Option<String>,
    /// This entry's hash (64 lowercase hex characters).
    pub hash: String,
}

/// What an entry records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryKind {
    /// A run started.
    RunStarted,
    /// A tool call.
    Call,
    /// The gate's decision on a call.
    Decision,
    /// A call's result.
    Result,
    /// A run ended.
    RunFinished,
    /// A script read a stored output (`callgate.read_output`).
    ReadOutput,
    /// An approval request, decided or expired (APP-003).
    Approval,
    /// An answer whose token authorized nothing (APP-003).
    ApprovalInvalid,
    /// A request a channel could not deliver (APP-005).
    ApprovalDeliveryFailed,
    /// A call of a resumed run served from its recorded result (JRN-004).
    Replayed,
    /// A change of a run's state (APP-006).
    RunState,
    /// A grant made (APP-004).
    Grant,
    /// A grant revoked (APP-004).
    GrantRevoked,
    GrantInvalid,
    /// A call site that refused its script at the plan preview, before any
    /// worker ran it (#510).
    SiteRefused,
    /// A script that ran without its type check, and why (EXE-005).
    TypeCheck,
}

impl EntryKind {
    /// The kind as stored: `run_started`, `call`, `decision`, `result`,
    /// `run_finished`, `read_output`, `approval`, `approval_invalid`,
    /// `approval_delivery_failed`, `replayed`, `run_state`, `grant`,
    /// `grant_revoked`, `grant_invalid`, `site_refused` or `type_check`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RunStarted => "run_started",
            Self::Call => "call",
            Self::Decision => "decision",
            Self::Result => "result",
            Self::RunFinished => "run_finished",
            Self::ReadOutput => "read_output",
            Self::Approval => "approval",
            Self::ApprovalInvalid => "approval_invalid",
            Self::ApprovalDeliveryFailed => "approval_delivery_failed",
            Self::Replayed => "replayed",
            Self::RunState => "run_state",
            Self::Grant => "grant",
            Self::GrantRevoked => "grant_revoked",
            Self::GrantInvalid => "grant_invalid",
            Self::SiteRefused => "site_refused",
            Self::TypeCheck => "type_check",
        }
    }
}

impl FromStr for EntryKind {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        Ok(match text {
            "run_started" => Self::RunStarted,
            "call" => Self::Call,
            "decision" => Self::Decision,
            "result" => Self::Result,
            "run_finished" => Self::RunFinished,
            "read_output" => Self::ReadOutput,
            "approval" => Self::Approval,
            "approval_invalid" => Self::ApprovalInvalid,
            "approval_delivery_failed" => Self::ApprovalDeliveryFailed,
            "replayed" => Self::Replayed,
            "run_state" => Self::RunState,
            "grant" => Self::Grant,
            "grant_revoked" => Self::GrantRevoked,
            "grant_invalid" => Self::GrantInvalid,
            "site_refused" => Self::SiteRefused,
            "type_check" => Self::TypeCheck,
            other => return Err(format!("unknown entry kind `{other}`")),
        })
    }
}

/// The idempotency key of a call (data.md, "Idempotency"): lowercase hex
/// SHA-256 of the canonical JSON of `[run_id, sequence, tool, args_hash]`.
pub fn idempotency_key(run_id: &str, sequence: u64, tool: &str, args_hash: &ArgsHash) -> String {
    hex_sha256(key_input(run_id, sequence, tool, args_hash).as_bytes())
}

fn key_input(run_id: &str, sequence: u64, tool: &str, args_hash: &ArgsHash) -> String {
    canonical_json(&json!([run_id, sequence, tool, args_hash.to_string()]))
}

// --- configuration ------------------------------------------------------------------

/// The secret values loaded right now, and their encodings (CRD-003): what
/// the journal must never store. The set can grow while callgate runs, as
/// servers start and their secrets are resolved.
pub trait SecretValues: Send + Sync {
    /// `value` with every string, and every object key, that holds a loaded
    /// secret redacted.
    fn redact(&self, value: &Value) -> Value;

    /// [`redact`](Self::redact) of `value`, and the name each of its
    /// top-level keys has in it, in `value`'s key order, from the one set
    /// of secrets loaded now: the redaction's own key mapping, so what is
    /// kept or looked up by key names the key as the redacted object has it
    /// (N2 of the re-check of #288). By default each key is redacted as the
    /// only key of an object; an implementation whose redaction renames
    /// keys that then meet, or whose secrets can change between two calls,
    /// gives its own.
    fn redact_keyed(&self, value: &Value) -> (Value, Vec<String>) {
        let keys = match value {
            Value::Object(map) => map
                .keys()
                .map(|key| {
                    let alone = Value::Object(Map::from_iter([(key.clone(), Value::Null)]));
                    match self.redact(&alone) {
                        Value::Object(map) if map.len() == 1 => map
                            .into_iter()
                            .next()
                            .map(|(key, _)| key)
                            .unwrap_or_default(),
                        // Not an object of one key: the key as a string.
                        _ => match self.redact(&Value::String(key.clone())) {
                            Value::String(shown) => shown,
                            other => other.to_string(),
                        },
                    }
                })
                .collect(),
            _ => Vec::new(),
        };
        (self.redact(value), keys)
    }

    /// How many bytes at the end of `text` are the start of a secret cut
    /// short, on a character boundary: what a cut drops so it leaves no
    /// part of one (#146). None by default.
    fn partial_suffix(&self, text: &str) -> usize {
        let _ = text;
        0
    }
}

/// How the journal redacts and queues.
#[derive(Clone, Default)]
pub struct JournalConfig {
    redact: Vec<Vec<String>>,
    values: Option<Arc<dyn SecretValues>>,
    mac_key: Option<[u8; 32]>,
    result_key: Option<Arc<ResultKey>>,
    queue_capacity: Option<usize>,
    write_timeout: Option<Duration>,
    clock: Option<Arc<dyn Clock>>,
}

impl fmt::Debug for JournalConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JournalConfig")
            .field("redact", &self.redact)
            .field("values", &self.values.as_ref().map(|_| "<set>"))
            // The key itself is never shown.
            .field("mac_key", &self.mac_key.map(|_| "<set>"))
            .field("result_key", &self.result_key.as_ref().map(|_| "<set>"))
            .field("queue_capacity", &self.queue_capacity)
            .field("write_timeout", &self.write_timeout)
            .field("clock", &self.clock)
            .finish()
    }
}

impl JournalConfig {
    /// Argument paths to redact (`[journal] redact`), such as `args.password`
    /// or `args.auth.token`. Paths that do not start with `args.` are ignored.
    pub fn redact(mut self, paths: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.redact = paths
            .into_iter()
            .filter_map(|path| {
                let path: String = path.into();
                let rest = path.strip_prefix("args.")?;
                Some(rest.split('.').map(str::to_owned).collect())
            })
            .collect();
        self
    }

    /// The loaded secret values (CRD-003). A call whose arguments hold one is
    /// stored with them redacted, and with MACs instead of plain hashes, as a
    /// call with a redacted path is; a result that holds one is stored with
    /// `result_mac` instead of `result_hash`.
    pub fn secret_values(mut self, values: Arc<dyn SecretValues>) -> Self {
        self.values = Some(values);
        self
    }

    /// The journal MAC key (the secret `callgate/journal-mac`). For calls with
    /// a redacted field the journal stores HMACs under this key instead of the
    /// plain hashes; without a key it stores neither.
    pub fn mac_key(mut self, key: [u8; 32]) -> Self {
        self.mac_key = Some(key);
        self
    }

    /// The result key (the secret `callgate.result-key`), which seals the
    /// outcomes [`Journal::record_outcome`] records and opens them for
    /// [`Journal::recorded_outcome`] (JRN-004). Without it, recording an
    /// outcome fails its run.
    pub fn result_key(mut self, key: ResultKey) -> Self {
        self.result_key = Some(Arc::new(key));
        self
    }

    /// Records the queue holds before writers block (`[journal]
    /// queue_capacity`; default 10,000, clamped to 100..=1,000,000).
    pub fn queue_capacity(mut self, capacity: usize) -> Self {
        let (min, max) = QUEUE_CAPACITY_RANGE;
        self.queue_capacity = Some(capacity.clamp(min, max));
        self
    }

    /// How long one store operation may take before it counts as a store
    /// error (`[journal] write_timeout`; default 30 s, clamped to 1 s..=10 min).
    pub fn write_timeout(mut self, timeout: Duration) -> Self {
        let (min, max) = WRITE_TIMEOUT_RANGE;
        self.write_timeout = Some(timeout.clamp(min, max));
        self
    }

    /// The host's clock (#266), which dates each record's `at_ms`. `serve`
    /// gives the one clock it dates everything with, so under the test clock
    /// a run's records, its id and its worker read the same time. The
    /// journal reads no other clock: without one, `at_ms` is 0.
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Now on the clock, in ms since the Unix epoch; 0 without a clock.
    fn now_ms(&self) -> u64 {
        self.clock.as_deref().map_or(0, now_ms)
    }
}

// --- errors ---------------------------------------------------------------------------

/// A journal operation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalError {
    code: &'static str,
    message: String,
    /// A stored entry was read and does not decode, as opposed to a store
    /// that could not be read (#498).
    undecodable: bool,
}

impl JournalError {
    fn failed(message: impl Into<String>) -> Self {
        Self {
            code: "journal_error",
            message: message.into(),
            undecodable: false,
        }
    }

    /// The store's `error`, keeping whether an entry did not decode.
    fn of_store(error: &StoreError) -> Self {
        Self {
            undecodable: error.is_undecodable(),
            ..Self::failed(error.to_string())
        }
    }

    /// The error code for calls and runs: `journal_error`.
    pub fn code(&self) -> &'static str {
        self.code
    }

    /// Whether a stored entry was read and does not decode, which a retry
    /// cannot help, as opposed to a store that could not be read (#498).
    pub fn is_undecodable(&self) -> bool {
        self.undecodable
    }
}

impl fmt::Display for JournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for JournalError {}

// --- the journal ----------------------------------------------------------------------

/// The append-only journal of runs, calls, decisions and results.
pub struct Journal {
    shared: Arc<Shared>,
    store: Arc<dyn Store>,
    /// What the writer redacts with, for [`Journal::bind_arguments`].
    config: JournalConfig,
    /// When and how the writer's task ended.
    writer: Ended,
}

impl fmt::Debug for Journal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Journal").finish_non_exhaustive()
    }
}

struct Shared {
    queue: Mutex<Queue>,
    /// One permit per free queue slot. A hot-path record takes one before it
    /// is queued; the writer returns them when it takes the records.
    slots: Semaphore,
    /// The writer task waits here while the queue is empty.
    wake: Notify,
    capacity: usize,
    /// Hot-path writes that found the queue full and had to wait.
    queue_waits: AtomicU64,
    /// When the last full-queue warning was logged, and the waits since.
    queue_warning: Mutex<(Option<Instant>, u64)>,
    /// Redacted calls and decisions written with no MAC key (#70).
    redacted_without_mac_key: AtomicU64,
    /// When the last error about them was logged, and the records since.
    no_mac_key_error: Mutex<(Option<Instant>, u64)>,
    /// Runs whose records the store refused: each one's next call is
    /// refused here (no audit, no action). A mark is dropped once this
    /// process stores the run's `run_finished` (#393), and the set has no
    /// cap. So a run that failed here, suspended, and was then resumed and
    /// ended by another process keeps its mark until this process exits:
    /// a store failure while the run ran here is rare, and the mark stays
    /// rather than let a later resume here write to a run whose records
    /// were refused. The mark says why, for that run alone (#468).
    failed_runs: Mutex<HashMap<String, FailedRun>>,
    /// Of the runs whose mark was dropped with no `flush` having reported
    /// it: the first one's report, and how many more there are. One report,
    /// so nothing grows with the runs that failed (#468).
    ended_unreported: Mutex<(Option<String>, u64)>,
    /// The claims this process holds on stored runs' rows.
    claims: Mutex<Claims>,
}

/// The failed runs that have not ended which one whole-journal `flush`
/// names; it counts the others, so its message is bounded (#468).
const FAILED_RUNS_NAMED: usize = 8;

/// Why a run is not writable.
struct FailedRun {
    /// The first failure's message.
    message: String,
    /// Whether a whole-journal `flush` reported it: each does so once, and
    /// the run's own `flush_run` every time (#468).
    reported: bool,
}

impl FailedRun {
    /// What a whole-journal `flush` says of run `run_id`.
    fn report(&self, run_id: &str) -> String {
        format!("run {run_id}: {}", self.message)
    }
}

/// What every waiter and every run is told once the writer has ended.
const WRITER_STOPPED: &str = "the journal writer stopped";

/// The claims a process's records of stored runs are written under
/// ([`Journal::under_claim`]).
#[derive(Default)]
struct Claims {
    /// Each run's newest claim here, by run id: what this process knows of
    /// the run, never what a record is written under ([`AtWork::row`]).
    under: HashMap<String, RunClaim>,
    /// Each run's runners at work, by run id, oldest first (#544).
    runners: HashMap<String, Vec<AtWork>>,
    /// The next runner's id.
    next: u64,
    /// The claims being let go of ([`Journal::leave_claim`]), oldest first:
    /// the store has not said yet whether each still held its row.
    leaving: Vec<Leaving>,
    /// How many of this process's claimers of each run are at work
    /// ([`Journal::claimer`]). A run's claim, a lost one too, is forgotten
    /// once the last is done, and never before.
    at_work: HashMap<String, usize>,
    /// The writer has ended (#385): nothing more is held for a claimer.
    writer_gone: bool,
}

/// A claimer of a stored run at work in this process, from before it claims
/// the run's row until it can journal nothing more for the run: it is
/// dropped then ([`Journal::claimer`]).
#[must_use = "the run's claim is forgotten once its claimers are dropped"]
///
/// A live run has one too, from before it stores its row. It is a runner:
/// what the run journals inside its scope ([`Journal::as_runner`]) is
/// written under its own row and no other's (#544). A clone is the same
/// runner, at work until the last clone is dropped.
#[derive(Clone)]
pub struct Claimer(Arc<Working>);

/// A [`Claimer`]'s part that ends its work once, with its last clone.
struct Working {
    shared: Arc<Shared>,
    run_id: String,
    id: u64,
}

impl Working {
    /// Whether it runs run `run_id` for the journal of `shared`.
    fn runs(&self, shared: &Arc<Shared>, run_id: &str) -> bool {
        self.run_id == run_id && Arc::ptr_eq(&self.shared, shared)
    }
}

impl Claimer {
    /// The run it runs.
    pub fn run_id(&self) -> &str {
        &self.0.run_id
    }

    /// Whether the two are one runner.
    fn is(&self, other: &Claimer) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

/// A runner at work, and its own row of its run.
struct AtWork {
    id: u64,
    /// What its records are written under: `None` while its run has no row
    /// of its own, before it stored one or once it let go of it.
    row: Option<RunnerRow>,
    /// The row it let go of, which the store still has: any claim may take
    /// that row, here or in another process, so this runner writes nothing
    /// more. `None` for one that never had a row, or removed it.
    left: Option<OwnRow>,
}

impl AtWork {
    /// It lets go of its row, which stays in the store. A lost one stays
    /// lost.
    fn let_go(&mut self) -> Option<OwnRow> {
        let row = self.row.take_if(|row| !row.lost)?;
        self.left = Some(row.own.clone());
        Some(row.own)
    }
}

/// A runner's own row.
struct RunnerRow {
    own: OwnRow,
    /// Another claim has the row, as the store said, or as this process
    /// took it.
    lost: bool,
}

tokio::task_local! {
    /// Whose work the task does ([`Journal::as_runner`]).
    static SCOPE: Scope;
}

/// Whose work a task does.
#[derive(Clone)]
enum Scope {
    /// One runner's.
    Runner(Claimer),
    /// A runner's inside another's, which is a mistake in the code: nobody
    /// says which of the two a record is of, so none is written.
    Nested,
}

impl fmt::Debug for Claimer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Claimer").field(&self.0.run_id).finish()
    }
}

impl Drop for Working {
    fn drop(&mut self) {
        let mut claims = lock(&self.shared.claims);
        if let Some(runners) = claims.runners.get_mut(&self.run_id) {
            runners.retain(|runner| runner.id != self.id);
            if runners.is_empty() {
                claims.runners.remove(&self.run_id);
            }
        }
        let left = claims.at_work.get_mut(&self.run_id).map_or(0, |at_work| {
            *at_work -= 1;
            *at_work
        });
        if left == 0 {
            claims.at_work.remove(&self.run_id);
            claims.under.remove(&self.run_id);
        }
    }
}

/// A claim this process's records of a stored run are written under.
struct RunClaim {
    held: Held,
    /// Another claim has the run's row, as the store said.
    lost: bool,
}

/// A claim being let go of, and what was queued for its run since.
struct Leaving {
    run_id: String,
    /// Whose it was; `None` for a claim no runner at work here had.
    runner: Option<u64>,
    own: OwnRow,
    /// The store refused a record queued before, under `held`: another
    /// claim has the row, whatever the claimer hears.
    refused: bool,
    /// In order, each with whether it holds a queue slot.
    items: Vec<(Item, bool)>,
}

/// How the store answered a claimer that let go of its run
/// ([`Journal::settle_claim`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LetGo {
    /// The claim held the row and removed it: the store has no row of the
    /// run, so what its runner journaled since is written under no claim.
    Removed,
    /// The claim held the row and gave it up, and the store still has it:
    /// another claim may take it, so its runner's writing has ended. What it
    /// journaled since is refused, as a record outside any scope is.
    Left,
    /// Another claim had the row: what its run journaled since is dropped,
    /// and the claim is lost.
    Lost,
    /// The store did not say, or did nothing: the run is still under the
    /// claim, which the store compares with each record.
    Kept,
}

/// What becomes of the records a runner journaled while it let go of a row.
enum Settled {
    /// Written, under this row, or under none.
    Under(Option<OwnRow>),
    /// Dropped: another claim has the row.
    Dropped,
    /// Refused: the runner let go of a row that the store still has.
    Refused,
}

/// Why a record of a runner that let go of a row still stored is refused.
const LEFT: &str = "after its runner let go of the run's row, which is still stored";

impl Claims {
    /// Marks `held` as run `run_id`'s lost claim, unless the run is under
    /// another claim of this process by now, or one is being let go of, or
    /// no claimer of the run is at work here, who alone could still write.
    fn lose(&mut self, run_id: &str, held: &Held) {
        match self.under.get_mut(run_id) {
            Some(claim) if claim.held == *held => claim.lost = true,
            Some(_) => {}
            None if self.leaving.iter().any(|leaving| leaving.run_id == run_id) => {}
            None if !self.at_work.contains_key(run_id) => {}
            None => {
                let claim = RunClaim {
                    held: held.clone(),
                    lost: true,
                };
                self.under.insert(run_id.to_owned(), claim);
            }
        }
    }

    /// The rows of run `run_id`'s runners that are `own`.
    fn rows_of<'a>(
        &'a mut self,
        run_id: &str,
        own: &'a OwnRow,
    ) -> impl Iterator<Item = &'a mut Option<RunnerRow>> {
        self.runners
            .get_mut(run_id)
            .into_iter()
            .flatten()
            .map(|runner| &mut runner.row)
            .filter(move |row| row.as_ref().is_some_and(|row| row.own == *own))
    }

    /// Runner `id`'s own row of run `run_id`, to read or to set, while it is
    /// at work.
    fn row_mut(&mut self, run_id: &str, id: u64) -> Option<&mut Option<RunnerRow>> {
        self.runners
            .get_mut(run_id)?
            .iter_mut()
            .find(|runner| runner.id == id)
            .map(|runner| &mut runner.row)
    }

    /// Runner `id`'s own row of run `run_id`, if it has one.
    fn row(&self, run_id: &str, id: u64) -> Option<&RunnerRow> {
        self.runners
            .get(run_id)?
            .iter()
            .find(|runner| runner.id == id)?
            .row
            .as_ref()
    }

    /// Whether runner `id` of run `run_id` let go of a row that the store
    /// still has.
    fn left(&self, run_id: &str, id: u64) -> bool {
        let runners = self.runners.get(run_id).into_iter().flatten();
        let mut left = runners.filter(|runner| runner.left.is_some());
        left.any(|runner| runner.id == id)
    }

    /// Whether runner `id` of run `run_id` may still have a record stored:
    /// it is at work, and neither lost its row nor let go of one that the
    /// store still has.
    fn writes(&self, run_id: &str, id: u64) -> bool {
        let runners = self.runners.get(run_id).into_iter().flatten();
        let mut runner = runners.filter(|runner| runner.id == id);
        runner
            .any(|runner| runner.left.is_none() && runner.row.as_ref().is_none_or(|row| !row.lost))
    }

    /// Whether this process knows that run `run_id` has a row: a runner of
    /// it here stored or claimed it, and is at work.
    fn has_row(&self, run_id: &str) -> bool {
        self.under.contains_key(run_id)
            || self.runners.get(run_id).is_some_and(|runners| {
                let has = |runner: &AtWork| runner.row.is_some() || runner.left.is_some();
                runners.iter().any(has)
            })
            || self.leaving.iter().any(|leaving| leaving.run_id == run_id)
    }

    /// The store refused a group of run `run_id`'s written under `own`: the
    /// row is lost to whichever runner here still has it, or is letting go
    /// of it. One let go of already is no longer anyone's here.
    fn refused(&mut self, run_id: &str, own: &OwnRow) {
        if let OwnRow::Held(held) = own
            && let Some(claim) = self.under.get_mut(run_id)
            && claim.held == *held
        {
            claim.lost = true;
        }
        for row in self.rows_of(run_id, own).flatten() {
            row.lost = true;
        }
        for leaving in &mut self.leaving {
            if leaving.run_id == run_id && leaving.own == *own {
                leaving.refused = true;
            }
        }
    }

    /// The row that runner `id` of run `run_id` is letting go of, whose
    /// answer its records wait for: none once the writer has ended, so a
    /// record goes to the queue, which drops it.
    fn leaving(&mut self, run_id: &str, id: u64) -> Option<&mut Leaving> {
        if self.writer_gone {
            return None;
        }
        self.leaving
            .iter_mut()
            .rev()
            .find(|leaving| leaving.run_id == run_id && leaving.runner == Some(id))
    }
}

impl Shared {
    /// Queues `body` for run `run_id`, a record its own runner journals, in
    /// one step under that runner's own row as it is now, or, while it lets
    /// go of the row, held until the store answered it (#544). The runner is
    /// the one in whose scope this is called ([`Journal::as_runner`]), and
    /// no other's claim is ever looked up for it.
    ///
    /// With none named, a record of a run that this process knows to have a
    /// row is refused, and the run fails: it could be of a runner that lost
    /// the row. So is any record inside two scopes at once, and one of a
    /// runner that let go of a row the store still has.
    ///
    /// So a runner that had a row writes under no condition only once it
    /// removed the row itself. One that never stored or claimed a row does
    /// too, and the store is not asked: whether the run has a row, or another
    /// claim has it, is not known here, also after the store refused this
    /// runner its claim. That is a rule for the callers: a runner claims
    /// before its first record of a run that may be stored, and journals
    /// nothing once its claim was refused.
    fn queue_claimed(self: &Arc<Self>, run_id: String, at_ms: u64, body: Body, holds_slot: bool) {
        let scope = SCOPE.try_with(Clone::clone).ok();
        let mut claims = lock(&self.claims);
        let refused = match &scope {
            Some(Scope::Nested) => Some("inside two runners' scopes"),
            Some(Scope::Runner(runner)) if runner.0.runs(self, &run_id) => {
                claims.left(&run_id, runner.0.id).then_some(LEFT)
            }
            _ if claims.has_row(&run_id) => Some("outside its runner's scope"),
            _ => None,
        };
        if let Some(why) = refused {
            drop(claims);
            self.refuse(&run_id, body, holds_slot, why);
            return;
        }
        let runner = match &scope {
            Some(Scope::Runner(runner)) if runner.0.runs(self, &run_id) => Some(runner.0.id),
            _ => None,
        };
        let own = runner
            .and_then(|id| claims.row(&run_id, id))
            .map(|row| Box::new(row.own.clone()));
        let leaving = runner.and_then(|id| claims.leaving(&run_id, id));
        let item = Item::Record {
            run_id,
            at_ms,
            body,
            runner,
            own,
        };
        match leaving {
            Some(leaving) => leaving.items.push((item, holds_slot)),
            None => self.push(item, holds_slot),
        }
    }

    /// Refuses `body`, a record of run `run_id` made `why`: the run fails,
    /// so nothing more of it is sent, and a decision's caller is told.
    fn refuse(&self, run_id: &str, body: Body, holds_slot: bool, why: &str) {
        let message = format!("a record of the run was made {why}, so it is not stored");
        tracing::error!(run_id, "{message}: a bug in callgate");
        fail_run(self, run_id, &message);
        if holds_slot {
            self.slots.add_permits(1);
        }
        if let Body::Decision(_, done) = body {
            let _ = done.send(Err(message));
        }
    }

    /// Adds `item` to the queue. `holds_slot` marks a hot-path record that
    /// took a slot.
    fn push(&self, item: Item, holds_slot: bool) {
        let mut queue = lock(&self.queue);
        if queue.gone {
            // Dropped, and its waiter, if it has one, is told so.
            return;
        }
        if holds_slot {
            queue.records += 1;
        }
        queue.items.push_back(item);
        drop(queue);
        self.wake.notify_one();
    }

    /// Whether the writer has ended: nothing is stored any more.
    fn writer_gone(&self) -> bool {
        lock(&self.queue).gone
    }

    /// The writer's task has ended, however it did (#385): nothing queued,
    /// held for a claimer, or queued later is stored, and each waiter of it
    /// is told so, at once, by its sender being dropped. It is not started
    /// again: after a panic between a write and its bookkeeping, what the
    /// writer knew of the chains may be wrong.
    ///
    /// It runs in a `Drop`, so nothing in it panics, and it holds the locks
    /// in the order the others take them, claims before queue. The writer
    /// holds neither here: its own guards are gone with its task's state.
    fn writer_ended(&self) {
        let mut claims = lock(&self.claims);
        let mut queue = lock(&self.queue);
        claims.writer_gone = true;
        queue.gone = true;
        let queued = std::mem::take(&mut queue.items);
        let held: Vec<_> = claims
            .leaving
            .iter_mut()
            .map(|leaving| std::mem::take(&mut leaving.items))
            .collect();
        drop(queue);
        drop(claims);
        self.slots.close();
        drop((queued, held));
    }

    /// Run `run_id`'s runner lets go of `own`, unless that row was lost: the
    /// run ended, and its row, which the store still has, keeps its answer or
    /// is removed next.
    fn leave(&self, run_id: &str, own: &OwnRow) {
        let mut claims = lock(&self.claims);
        if let OwnRow::Held(held) = own
            && claims
                .under
                .get(run_id)
                .is_some_and(|claim| claim.held == *held && !claim.lost)
        {
            claims.under.remove(run_id);
        }
        for runner in claims.runners.get_mut(run_id).into_iter().flatten() {
            if runner.row.as_ref().is_some_and(|row| row.own == *own) {
                runner.let_go();
            }
        }
    }

    /// Counts a `what` (a call, a rejected call, a decision, a result)
    /// written redacted and with no MAC key, and logs an error at most once per
    /// [`NO_MAC_KEY_ERROR_INTERVAL`], with the count since the last and no
    /// argument value (#70).
    fn count_no_mac_key(&self, what: &'static str) {
        self.redacted_without_mac_key
            .fetch_add(1, Ordering::Relaxed);
        let mut error = lock(&self.no_mac_key_error);
        let (last, since) = &mut *error;
        *since += 1;
        if last.is_none_or(|at| at.elapsed() >= NO_MAC_KEY_ERROR_INTERVAL) {
            tracing::error!(
                record = what,
                records = *since,
                "the journal wrote redacted records with no MAC key, so with neither a hash \
                 nor a MAC of their arguments or result: a bug, since startup refuses this"
            );
            *last = Some(Instant::now());
            *since = 0;
        }
    }
}

#[derive(Default)]
struct Queue {
    items: VecDeque<Item>,
    /// Hot-path records in `items`, each holding a slot (decisions and flush
    /// markers hold none).
    records: usize,
    closed: bool,
    /// The writer has ended: what is pushed is dropped.
    gone: bool,
}

enum Item {
    Record {
        run_id: String,
        at_ms: u64,
        body: Body,
        /// The runner that made it, if one is named.
        runner: Option<u64>,
        /// The row it is written under, that runner's own as it was queued.
        own: Option<Box<OwnRow>>,
    },
    Flush(oneshot::Sender<()>),
    /// Drops what the writer keeps for a run, once every record before it
    /// is written; writes nothing ([`Journal::forget`], #393).
    Forget(String),
    /// What the writer holds for runs, once every record before it is
    /// written (#393, criterion 4).
    #[cfg(test)]
    Held(oneshot::Sender<HeldRuns>),
    /// The runs the writer keeps any state for, once every record before
    /// it is written (test-hooks builds; C of the architect's review of
    /// #396 at `d3c445c1`).
    #[cfg(feature = "test-hooks")]
    HeldIds(oneshot::Sender<Vec<String>>),
}

enum Body {
    RunStarted(Box<RunRecord>),
    Call(CallRecord),
    Rejected(RejectedCall),
    Result(Box<ResultRecord>),
    RunFinished(Box<RunFinished>),
    ReadOutput(OutputRead),
    Approval(Box<ApprovalRecord>),
    ApprovalInvalid(ApprovalInvalid),
    ApprovalUnreadable(ApprovalUnreadable),
    DeliveryFailed(DeliveryFailed),
    Decision(Box<Decision>, Stored),
    /// A call's outcome, sealed, for `results`: a row, not an entry.
    Recorded(SealedResult),
    Replayed(Box<Replayed>),
    RunState(RunStateKind),
    /// A call the run's chain already holds, admitted to one more decision:
    /// not an entry (a resumed run's call that asked; APP-006).
    Readmit(Box<CallRecord>),
    Grant(Box<GrantRecord>),
    GrantRevoked(GrantRevoked),
    GrantInvalid(GrantInvalid),
    SiteRefused(Box<RefusedSite>),
    /// A script left unchecked, with why (EXE-005), and the pause it was
    /// refused a check in, when checks were paused (A-7 of the delta read
    /// of #251).
    Unchecked(&'static str, Option<TypeCheckPause>),
    /// A script checked but for the calls through these servers, whose
    /// stub sections the checker left out (EXE-005; D-3 of the delta read
    /// of #251).
    LeftOut(Vec<String>),
}

/// Where the writer reports whether a decision was stored, or why not.
type Stored = oneshot::Sender<Result<(), String>>;

/// Most servers a `type_check` record of a partly checked script names
/// (D-3 of the delta read of #251); `servers_total` counts them all.
const MAX_LEFT_OUT_SHOWN: usize = 16;

/// Why `serve`'s type checks are paused (EXE-005; A-7 of the delta read of
/// #251, the architect's ruling 8043458653): a closed list, with no text
/// from the checker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PauseReason {
    /// Starts of the checker failed.
    StartFailed,
    /// Checks ran out of their budget.
    Budget,
    /// Checkers that started stopped mid-check, or answered what their
    /// request cannot hold (F4 of the architect's read of `6b650915` on
    /// #251): neither a failed start nor a spent budget.
    Crash,
}

impl PauseReason {
    /// The name a `type_check` record gives it.
    pub fn as_str(self) -> &'static str {
        match self {
            PauseReason::StartFailed => "start_failed",
            PauseReason::Budget => "budget",
            PauseReason::Crash => "crash",
        }
    }
}

/// The type check's pause as it was when a script was refused a check
/// (`unavailable`; A-7 of the delta read of #251).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeCheckPause {
    /// Failures in a row: starts that failed, checks that ran out of their
    /// budget, and checks whose checker stopped mid-check or answered what
    /// its request cannot hold (`crash`).
    pub failures: u32,
    /// Why checks are paused: the failure that began the pause.
    pub reason: PauseReason,
    /// What the pause had left when the script was refused, in
    /// milliseconds: the record's `until_ms` is its `at_ms` plus this.
    pub left_ms: u64,
}

/// `CALLGATE_TEST_STORE=fail:approval_record` (test-hooks builds only; F1
/// of the review of #444): every `approval` record fails its store, as a
/// store error would, so its run is not writable and
/// [`Journal::flush_run`] says so. The record is not stored.
#[cfg(feature = "test-hooks")]
fn fails_approval_records() -> bool {
    std::env::var("CALLGATE_TEST_STORE")
        .is_ok_and(|value| value.split(',').any(|item| item == "fail:approval_record"))
}

/// `CALLGATE_TEST_STORE=fail:approval_record_once` (test-hooks builds
/// only; item 1 of the delta read of #444 at `4d07f52c`): the first
/// `approval` record of this process fails its store, as
/// `fail:approval_record` makes every one fail, and every later one is
/// stored. So a test can show what a claimer after a failed store does in
/// the same process.
#[cfg(feature = "test-hooks")]
fn fails_approval_record_once() -> bool {
    static FAILED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    std::env::var("CALLGATE_TEST_STORE").is_ok_and(|value| {
        value
            .split(',')
            .any(|item| item == "fail:approval_record_once")
    }) && !FAILED.swap(true, std::sync::atomic::Ordering::SeqCst)
}

/// The test stage `approval_storing` (test-hooks builds only; items 2 and
/// 3 of the delta read of #444 at `4d07f52c`): with
/// `CALLGATE_TEST_STORE=hold:<stages>:<dir>` naming it, the writer holds
/// before it stores records among which is an `approval` record. It
/// writes `<dir>/approval_storing-held`, and goes on once
/// `<dir>/approval_storing-release` exists, or after 120 s. Every record
/// queued meanwhile waits, and so does every flush: the record is queued
/// and not stored, as a slow store leaves it, so a test can have another
/// claimer act in between. Every write with such a record holds, until
/// the release file exists.
#[cfg(feature = "test-hooks")]
async fn hold_approval_storing(records: &[Queued]) {
    if !records
        .iter()
        .any(|record| matches!(record.body, Body::Approval(_)))
    {
        return;
    }
    let Ok(named) = std::env::var("CALLGATE_TEST_STORE") else {
        return;
    };
    let Some((stages, dir)) = crate::hold::named_hold(&named) else {
        return;
    };
    if !stages.split(',').any(|stage| stage == "approval_storing") {
        return;
    }
    let dir = std::path::Path::new(dir);
    let release = dir.join("approval_storing-release");
    if std::fs::write(dir.join("approval_storing-held"), b"").is_err() {
        return;
    }
    for _ in 0..6_000 {
        if release.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Marks run `run_id` not writable, with `message` for its own `flush_run`
/// and, once, for the next whole-journal `flush`: no audit, no action.
fn fail_run(shared: &Shared, run_id: &str, message: &str) {
    lock(&shared.failed_runs)
        .entry(run_id.to_owned())
        .or_insert_with(|| FailedRun {
            message: message.to_owned(),
            reported: false,
        });
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Journal {
    /// A journal over `store`. Starts the writer task, so it must be called
    /// inside a tokio runtime (of either flavour).
    pub fn new(store: Arc<dyn Store>, config: JournalConfig) -> Self {
        Self::with_chain_cap(store, config, MAX_CHAINS)
    }

    /// [`new`](Self::new), with the writer keeping the chain state of at
    /// most `max_chains` runs between writes. Tests use a small cap.
    fn with_chain_cap(store: Arc<dyn Store>, config: JournalConfig, max_chains: usize) -> Self {
        let capacity = config.queue_capacity.unwrap_or(DEFAULT_QUEUE_CAPACITY);
        let shared = Arc::new(Shared {
            queue: Mutex::new(Queue::default()),
            slots: Semaphore::new(capacity),
            wake: Notify::new(),
            capacity,
            queue_waits: AtomicU64::new(0),
            queue_warning: Mutex::new((None, 0)),
            redacted_without_mac_key: AtomicU64::new(0),
            no_mac_key_error: Mutex::new((None, 0)),
            failed_runs: Mutex::new(HashMap::new()),
            ended_unreported: Mutex::new((None, 0)),
            claims: Mutex::new(Claims::default()),
        });
        let writer = Writer {
            shared: shared.clone(),
            store: store.clone(),
            write_timeout: config.write_timeout.unwrap_or(DEFAULT_WRITE_TIMEOUT),
            config: config.clone(),
            chains: HashMap::new(),
            finished: std::collections::HashSet::new(),
            max_chains,
            unmatched_calls: HashMap::new(),
            asked: HashMap::new(),
        };
        let at_end = {
            let shared = shared.clone();
            move || shared.writer_ended()
        };
        let (task, writer) = Watched::new(writer.run(), at_end);
        tokio::spawn(task);
        Journal {
            shared,
            store,
            config,
            writer,
        }
    }

    /// The tasks this journal keeps for its whole life, by name, each with a
    /// future that ends when the task has, `true` when it panicked (#385).
    /// None is started again, and a process should not go on without one:
    /// once the writer has ended nothing is recorded, so every call is
    /// refused, and once the checkpoints' supervisor has, a checkpoint task
    /// that ends is not replaced. They end in order when the journal is
    /// closed or dropped, so stop waiting before that.
    pub fn tasks(&self) -> Vec<(&'static str, TaskEnd)> {
        let mut tasks = vec![("journal writer", self.writer.wait())];
        tasks.extend(self.store.tasks());
        tasks
    }

    /// `text` redacted, then cut at `max` characters ending with `…`, the
    /// start of a secret at the cut dropped (#146): how the journal shows a
    /// text it cuts.
    pub fn shown_text(&self, text: &str, max: usize) -> String {
        shown(&self.config, text, max)
    }

    /// `text`, which was cut before it was redacted, as the journal shows
    /// it: redacted, then cut at `max` characters, and ending with `…`
    /// whatever its length, the start of a secret at its end dropped (R2 of
    /// the re-check of #288). Every cut of text not yet redacted is followed
    /// by this drop, so a cut never leaves part of a secret, however short
    /// the text is once redacted.
    pub fn shown_cut_text(&self, text: &str, max: usize) -> String {
        shown_cut(&self.config, text, max, true)
    }

    /// A call's `arguments` as an approval request shows and binds them
    /// (R7.2 on #241), as the call's record stores them: redacted, and
    /// bound by their hash when nothing in them was redacted, else by their
    /// MAC under the MAC key. Without a MAC key, arguments with anything
    /// to redact cannot be bound.
    pub fn bind_arguments(&self, arguments: &Value) -> Result<(Value, BoundArgs), NoMacKey> {
        let (shown, redacted) = redact_arguments(&self.config, arguments);
        bound_by(&self.config, arguments, shown, redacted)
    }

    /// [`bind_arguments`](Self::bind_arguments), and the name each
    /// top-level key of `arguments` has in the shown arguments, from the
    /// same redaction: it renames a key that holds a secret, and a redacted
    /// path replaces only a value. Empty for arguments that are no object.
    /// What is kept or looked up by key uses the shown name, so no raw key
    /// is stored (N2 of the re-check of #288).
    pub fn bind_arguments_keyed(
        &self,
        arguments: &Value,
    ) -> Result<(Value, BoundArgs, std::collections::BTreeMap<String, String>), NoMacKey> {
        self.bind_arguments_hiding(arguments, &[])
    }

    /// `arguments` bound as [`bind_arguments_keyed`](Self::bind_arguments_keyed)
    /// binds them, with each top-level key in `hide` also shown as
    /// [`REDACTED`]: a plan site's dynamic argument that a path goes below
    /// and whose expression's text could hold a literal (#571). A hidden
    /// key counts as redacted, so the arguments bind by MAC, and with no
    /// MAC key they cannot be bound.
    pub fn bind_arguments_hiding(
        &self,
        arguments: &Value,
        hide: &[String],
    ) -> Result<(Value, BoundArgs, std::collections::BTreeMap<String, String>), NoMacKey> {
        let (shown, redacted, keys) = self.shown_hiding(arguments, hide);
        let (shown, args) = bound_by(&self.config, arguments, shown, redacted)?;
        Ok((shown, args, keys))
    }

    /// `arguments` redacted as [`bind_arguments_keyed`](Self::bind_arguments_keyed)
    /// redacts them, whether anything was, and the name each top-level key
    /// has in them, with no binding, so no MAC key is needed: how a plan
    /// site's position or mapping is shown, which nothing binds (#512).
    pub fn shown_arguments_keyed(
        &self,
        arguments: &Value,
    ) -> (Value, bool, std::collections::BTreeMap<String, String>) {
        self.shown_hiding(arguments, &[])
    }

    /// [`shown_arguments_keyed`](Self::shown_arguments_keyed), with each
    /// top-level key in `hide` shown as [`REDACTED`] beside the paths.
    fn shown_hiding(
        &self,
        arguments: &Value,
        hide: &[String],
    ) -> (Value, bool, std::collections::BTreeMap<String, String>) {
        let (mut by_path, mut by_paths) = redact(arguments, &self.config.redact);
        if let Value::Object(map) = &mut by_path {
            for key in hide {
                if let Some(value) = map.get_mut(key) {
                    *value = json!(REDACTED);
                    by_paths = true;
                }
            }
        }
        let (shown, names) = match &self.config.values {
            Some(values) => values.redact_keyed(&by_path),
            None => {
                let names = by_path
                    .as_object()
                    .map(|map| map.keys().cloned().collect())
                    .unwrap_or_default();
                (by_path.clone(), names)
            }
        };
        let redacted = by_paths || shown != by_path;
        let keys = arguments
            .as_object()
            .map(|map| map.keys().cloned().zip(names).collect())
            .unwrap_or_default();
        (shown, redacted, keys)
    }

    /// Whether any `[journal] redact` path is configured. The paths name a
    /// call's arguments, and none names a tool, so each could apply to any
    /// tool's arguments: a plan site's position that has no name is shown
    /// redacted when there is one (#512, criterion 2).
    pub fn redacts_paths(&self) -> bool {
        !self.config.redact.is_empty()
    }

    /// Whether a configured `[journal] redact` path starts at the argument
    /// `name`: one that names it or goes below it (#571). One that names it
    /// redacts it whole already; one that goes below finds nothing in a
    /// plan site's dynamic argument, which is its expression's text.
    pub fn paths_start_at(&self, name: &str) -> bool {
        self.config
            .redact
            .iter()
            .any(|path| path.first().is_some_and(|first| first == name))
    }

    /// Records that a run started. Does not wait for the store; waits only
    /// while the queue is full.
    pub async fn run_started(&self, run: RunRecord) {
        let run_id = run.run_id.clone();
        self.enqueue(run_id, Body::RunStarted(Box::new(run))).await;
    }

    /// Records a tool call. Does not wait for the store; waits only while the
    /// queue is full. Call it, and let it finish, before `Gate::check`: the
    /// call record admits the gate's decision about it. If this future is
    /// dropped before it finishes, the record may not be queued, and then a
    /// decision about the call is refused.
    pub async fn call(&self, call: CallRecord) {
        let run_id = call.run_id.clone();
        self.enqueue(run_id, Body::Call(call)).await;
    }

    /// Records a call refused before the gate. Does not wait for the store;
    /// waits only while the queue is full.
    pub async fn rejected(&self, call: RejectedCall) {
        let run_id = call.run_id.clone();
        self.enqueue(run_id, Body::Rejected(call)).await;
    }

    /// Records a call's result. Does not wait for the store; waits only
    /// while the queue is full.
    pub async fn result(&self, result: ResultRecord) {
        let run_id = result.run_id.clone();
        self.enqueue(run_id, Body::Result(Box::new(result))).await;
    }

    /// Admits one decision about `call`, whose call record the run's chain
    /// already holds, and writes nothing: a resumed run's call that asked
    /// before the run was suspended is decided again as the same call, with
    /// no second call record (APP-006, A6 of the review of #280). The
    /// caller checks first that `call` is the recorded one.
    pub async fn readmit(&self, call: CallRecord) {
        let run_id = call.run_id.clone();
        self.enqueue(run_id, Body::Readmit(Box::new(call))).await;
    }

    /// Records that a run ended. Does not wait for the store; waits only
    /// while the queue is full.
    pub async fn run_finished(&self, finished: RunFinished) {
        let run_id = finished.run_id.clone();
        self.enqueue(run_id, Body::RunFinished(Box::new(finished)))
            .await;
    }

    /// Records a script's `callgate.read_output`. Does not wait for the
    /// store; waits only while the queue is full.
    pub async fn read_output(&self, read: OutputRead) {
        let run_id = read.run_id.clone();
        self.enqueue(run_id, Body::ReadOutput(read)).await;
    }

    /// Records a call site that refused its script before it ran (#510).
    /// Does not wait for the store; waits only while the queue is full.
    pub async fn site_refused(&self, record: RefusedSite) {
        let run_id = record.run_id.clone();
        self.enqueue(run_id, Body::SiteRefused(Box::new(record)))
            .await;
    }

    /// Records an approval request's outcome: decided or expired. Does not
    /// wait for the store; waits only while the queue is full.
    pub async fn approval(&self, record: ApprovalRecord) {
        let run_id = record.run_id.clone();
        #[cfg(feature = "test-hooks")]
        if fails_approval_records() || fails_approval_record_once() {
            fail_run(
                &self.shared,
                &run_id,
                "the store did not take an approval record (CALLGATE_TEST_STORE)",
            );
            return;
        }
        self.enqueue(run_id, Body::Approval(Box::new(record))).await;
    }

    /// Records a grant made (APP-004). Does not wait for the store; waits
    /// only while the queue is full.
    pub async fn grant(&self, record: GrantRecord) {
        let run_id = record.run_id.clone();
        self.enqueue(run_id, Body::Grant(Box::new(record))).await;
    }

    /// Records a grant revoked (APP-004), in the chain keyed by the grant's
    /// id. Does not wait for the store; waits only while the queue is full.
    pub async fn grant_revoked(&self, record: GrantRevoked) {
        let run_id = record.grant_id.clone();
        self.enqueue_unclaimed(run_id, Body::GrantRevoked(record))
            .await;
    }

    /// Records a grant row that failed its seal, in the run whose call
    /// read it (R7 of the re-check of #289). Does not wait for the store;
    /// waits only while the queue is full.
    pub async fn grant_invalid(&self, invalid: GrantInvalid) {
        let run_id = invalid.run_id.clone();
        self.enqueue(run_id, Body::GrantInvalid(invalid)).await;
    }

    /// Records an answer whose token authorized nothing. Does not wait for
    /// the store; waits only while the queue is full.
    pub async fn approval_invalid(&self, invalid: ApprovalInvalid) {
        let run_id = invalid.run_id.clone();
        self.enqueue_unclaimed(run_id, Body::ApprovalInvalid(invalid))
            .await;
    }

    /// Records the end of a request whose row cannot be read (#588), as
    /// `approval_invalid`. It stands where the request's `approval` record
    /// would, so it is queued as that one is, under the run's claim when
    /// this process holds one: a claimer that outlived its lease leaves no
    /// second one. Does not wait for the store; waits only while the queue
    /// is full.
    pub async fn approval_unreadable(&self, ended: ApprovalUnreadable) {
        let run_id = ended.run_id.clone();
        self.enqueue(run_id, Body::ApprovalUnreadable(ended)).await;
    }

    /// Records that run `run_id`'s script runs without its type check
    /// (EXE-005; the rulings on #228), and why: `bounds`, `timeout`, `crash`,
    /// `error` or `unavailable`. Does not wait for the store; waits only while the queue
    /// is full.
    pub async fn type_check_skipped(&self, run_id: &str, cause: &'static str) {
        self.enqueue(run_id.to_owned(), Body::Unchecked(cause, None))
            .await;
    }

    /// Records that run `run_id`'s script runs without its type check
    /// because checks are paused (`unavailable`; EXE-005), with the pause as
    /// it was when the script was refused (A-7 of the delta read of #251,
    /// the architect's ruling 8043458653): `failures`, `reason` and
    /// `until_ms`, the record's own `at_ms` plus what the pause had left.
    /// Does not wait for the store; waits only while the queue is full.
    pub async fn type_check_paused(&self, run_id: &str, pause: TypeCheckPause) {
        self.enqueue(
            run_id.to_owned(),
            Body::Unchecked("unavailable", Some(pause)),
        )
        .await;
    }

    /// Records that run `run_id`'s script was checked but for the calls
    /// through `servers`, the modules whose stub sections the checker left
    /// out (EXE-005; D-3 of the delta read of #251): a `type_check` record
    /// with a cause of its own naming them, bounded. Does not wait for the
    /// store; waits only while the queue is full.
    pub async fn type_check_left_out(&self, run_id: &str, servers: &[String]) {
        self.enqueue(run_id.to_owned(), Body::LeftOut(servers.to_vec()))
            .await;
    }

    /// Records a failed delivery of an approval request. Does not wait for
    /// the store; waits only while the queue is full.
    pub async fn approval_delivery_failed(&self, failed: DeliveryFailed) {
        let run_id = failed.run_id.clone();
        self.enqueue_unclaimed(run_id, Body::DeliveryFailed(failed))
            .await;
    }

    /// Records `outcome`, call `sequence`'s outcome as run `run_id`'s script
    /// saw it, in the store's `results` table, sealed under the result key
    /// (JRN-004; data.md, "Recorded results"). It is sealed here, before it
    /// is queued (finding 5 of the review of #242), so the writer only
    /// stores bytes and no decision waits for a seal; a large one is sealed
    /// off the async threads. Does not wait for the store; waits only while
    /// the queue is full. A row that cannot be sealed or stored fails the
    /// run, as any record the store refuses does.
    pub async fn record_outcome(&self, run_id: &str, sequence: u64, outcome: Value) {
        match self.seal(run_id, sequence, &outcome).await {
            Ok(row) => self.enqueue(run_id.to_owned(), Body::Recorded(row)).await,
            Err(message) => fail_run(&self.shared, run_id, &message),
        }
    }

    /// Records `stubs`, the stubs and names script run `run_id` starts
    /// with, as its stubs row in the store's `results` table, sealed under
    /// the result key (JRN-005, OQ1 on #222): a replay binds the names the
    /// run had, whatever the catalog says since. Queued as a call's outcome
    /// is; a row that cannot be sealed or stored fails the run.
    pub async fn record_stubs(&self, run_id: &str, stubs: &Value) {
        let Some(key) = self.config.result_key.clone() else {
            fail_run(
                &self.shared,
                run_id,
                &format!(
                    "the stubs of run {run_id} cannot be recorded: there is no \
                     `{RESULT_KEY_SECRET}`"
                ),
            );
            return;
        };
        let sealed = serde_json::to_vec(stubs)
            .map_err(|error| error.to_string())
            .and_then(|bytes| {
                key.seal_stubs(run_id, &bytes)
                    .map_err(|error| error.to_string())
            });
        match sealed {
            Ok(sealed) => {
                let row = SealedResult {
                    run_id: run_id.to_owned(),
                    sequence: STUBS_SEQUENCE,
                    sealed,
                };
                self.enqueue(run_id.to_owned(), Body::Recorded(row)).await;
            }
            Err(message) => fail_run(&self.shared, run_id, &message),
        }
    }

    /// `outcome`, call `sequence` of `run_id`, as its sealed row: its JSON
    /// as given, sealed under the result key; or why it cannot be.
    async fn seal(
        &self,
        run_id: &str,
        sequence: u64,
        outcome: &Value,
    ) -> Result<SealedResult, String> {
        let key = self.config.result_key.clone().ok_or_else(|| {
            format!(
                "the result of call #{sequence} of run {run_id} cannot be recorded: there is no \
                 `{RESULT_KEY_SECRET}`"
            )
        })?;
        let bytes = serde_json::to_vec(outcome).map_err(|error| error.to_string())?;
        let id = run_id.to_owned();
        let sealed = if bytes.len() <= SEAL_INLINE_BYTES {
            key.seal(&id, sequence, &bytes)
        } else {
            match tokio::task::spawn_blocking(move || key.seal(&id, sequence, &bytes)).await {
                Ok(sealed) => sealed,
                Err(joined) => {
                    return Err(format!(
                        "sealing a recorded result stopped: {}",
                        callgate_proto::text::join_error_text(joined.is_panic())
                    ));
                }
            }
        };
        let sealed = sealed.map_err(|error| error.to_string())?;
        Ok(SealedResult {
            run_id: run_id.to_owned(),
            sequence,
            sealed,
        })
    }

    /// The outcome recorded for call `sequence` of `run_id`, opened, if one
    /// is stored: what [`record_outcome`](Self::record_outcome) was given.
    /// A row still in the queue is not seen; [`flush`](Self::flush) first.
    /// A row that does not open (changed, moved from another call, or
    /// sealed under another key) is a `journal_error` naming the run and
    /// the sequence (ruling 3 on #221).
    pub async fn recorded_outcome(
        &self,
        run_id: &str,
        sequence: u64,
    ) -> Result<Option<Value>, JournalError> {
        let Some(row) = self
            .store
            .sealed_result(run_id, sequence)
            .await
            .map_err(|e| JournalError::failed(e.to_string()))?
        else {
            return Ok(None);
        };
        let key = self.config.result_key.as_ref().ok_or_else(|| {
            JournalError::failed(format!(
                "the result of call #{sequence} of run {run_id} is recorded, and there is no \
                 `{RESULT_KEY_SECRET}` to open it"
            ))
        })?;
        let bytes = key
            .open(run_id, sequence, &row)
            .map_err(|e| JournalError::failed(e.to_string()))?;
        serde_json::from_slice(&bytes).map(Some).map_err(|_| {
            JournalError::failed(format!(
                "the recorded result of call #{sequence} of run {run_id} is not JSON"
            ))
        })
    }

    /// Drops what the writer keeps for run `run_id`, once every record
    /// queued before this call is written: its chain state, its call
    /// records no decision used, and its asks. Writes nothing, and keeps the
    /// run's failure mark. For a run that stops running in this process
    /// with no record that says so: a live run that lost its claim to a
    /// resume elsewhere (#393).
    pub fn forget(&self, run_id: &str) {
        let runner = self.runner_here(run_id).map(|runner| runner.0.id);
        let mut claims = lock(&self.shared.claims);
        let item = Item::Forget(run_id.to_owned());
        match runner.and_then(|id| claims.leaving(run_id, id)) {
            // After the records of the run that wait.
            Some(leaving) => leaving.items.push((item, false)),
            None => self.shared.push(item, false),
        }
    }

    /// Does `work` as `runner`: each record of its run that `work` journals
    /// is written under `runner`'s own row, whichever other runner of the
    /// run this process has (#544). Every runner of a run works inside one,
    /// from its claim, or its start, to its last record. A record of a run
    /// that has a row here, made outside any scope, is refused and fails the
    /// run, and so is one made by a task that `work` starts, which is outside
    /// it.
    ///
    /// Inside the same runner's scope this does nothing more. Inside another
    /// runner's it is a mistake in the code, and no record made there is
    /// written.
    ///
    /// `work` is a whole run, so it is boxed: held in place, each scope
    /// would hold it twice over on its caller's stack.
    pub fn as_runner<T>(
        &self,
        runner: &Claimer,
        work: impl Future<Output = T>,
    ) -> impl Future<Output = T> {
        let work = Box::pin(work);
        async move {
            let scope = match SCOPE.try_with(Clone::clone) {
                Err(_) => Scope::Runner(runner.clone()),
                Ok(Scope::Runner(at)) if at.is(runner) => Scope::Runner(at),
                Ok(_) => Scope::Nested,
            };
            SCOPE.scope(scope, work).await
        }
    }

    /// The runner in whose scope this is called, if it is run `run_id`'s.
    fn runner_here(&self, run_id: &str) -> Option<Claimer> {
        match SCOPE.try_with(Clone::clone) {
            Ok(Scope::Runner(runner)) if runner.0.runs(&self.shared, run_id) => Some(runner),
            _ => None,
        }
    }

    /// Run `run_id`'s runner at work here: the one in whose scope this is
    /// called, or a new one ([`claimer`](Self::claimer)).
    pub fn runner(&self, run_id: &str) -> Claimer {
        self.runner_here(run_id)
            .unwrap_or_else(|| self.claimer(run_id))
    }

    /// From here each record that `claimer`, a runner of a stored run,
    /// journals is written under `held`, the claim it took the run's row
    /// with (#435, part 3): the store writes it only while that claim holds
    /// the row, in one transaction, whatever this process's clock says. A
    /// record of a claim that is lost is dropped, with every record queued
    /// beside it; a decision's caller gets an error, so its call is not sent;
    /// and [`ensure_writable`](Self::ensure_writable) refuses the run here.
    /// Another run's `flush` hears nothing of it. The store gave `claimer`
    /// the row, so every other runner of the run here has lost it (#544).
    ///
    /// What `claimer` journaled since it began to let go of an earlier row
    /// ([`leave_row`](Self::leave_row)) is written now, under `held`.
    ///
    /// Its runner's records only: one that no claimer writes
    /// ([`approval_invalid`](Self::approval_invalid),
    /// [`approval_delivery_failed`](Self::approval_delivery_failed)) is
    /// written under no claim, whoever has the row.
    ///
    /// `claimer` is the run's claimer at work, so no claim is kept here for
    /// a run that has none.
    pub fn under_claim(&self, claimer: &Claimer, held: &Held) {
        debug_assert!(
            Arc::ptr_eq(&self.shared, &claimer.0.shared),
            "a claimer of another journal"
        );
        let run_id = claimer.0.run_id.as_str();
        let mut claims = lock(&self.shared.claims);
        // The same claim, lost already, stays lost.
        if claims
            .under
            .get(run_id)
            .is_none_or(|claim| claim.held != *held)
        {
            claims.under.insert(
                run_id.to_owned(),
                RunClaim {
                    held: held.clone(),
                    lost: false,
                },
            );
        }
        self.own_row(&mut claims, claimer, OwnRow::Held(held.clone()));
    }

    /// From here each record that `runner` journals is written only while
    /// its run's row is still `row`, as `runner` just stored it, claimed by
    /// nobody since (#544). A record it queued before carries what it
    /// carried then: nothing, for a run that had no row. What it journaled
    /// while it let go of the claim it stored the run again under
    /// ([`leave_claim`](Self::leave_claim)) is written now, under this row.
    pub fn row_stored(&self, runner: &Claimer, row: &SuspendedRow) {
        let mut claims = lock(&self.shared.claims);
        self.own_row(&mut claims, runner, row.untaken());
    }

    /// `runner`'s own row is `own` now: the store said so. Any other's of the
    /// run is lost, and what `runner` journaled while the store had not
    /// answered is written under `own`.
    fn own_row(&self, claims: &mut Claims, runner: &Claimer, own: OwnRow) {
        let (run_id, id) = (runner.0.run_id.as_str(), runner.0.id);
        for other in claims.runners.get_mut(run_id).into_iter().flatten() {
            if other.id == id {
                other.left = None;
                // The same row, lost already, stays lost.
                if other.row.as_ref().is_none_or(|row| row.own != own) {
                    other.row = Some(RunnerRow {
                        own: own.clone(),
                        lost: false,
                    });
                }
            } else if let Some(row) = &mut other.row {
                row.lost = true;
            }
        }
        let at = claims
            .leaving
            .iter()
            .position(|leaving| leaving.run_id == run_id && leaving.runner == Some(id));
        if let Some(left) = at.map(|at| claims.leaving.remove(at)) {
            self.settle(run_id, left.items, &Settled::Under(Some(own)));
        }
    }

    /// Run `run_id`'s claimer starts to let go of `held`: it stores the run
    /// again, gives its row back, ends its lease or removes it. What is
    /// queued already is still written under `held`
    /// ([`flush_leaving`](Self::flush_leaving) waits for it). What the run
    /// journals from here is held until [`settle_claim`](Self::settle_claim)
    /// says how the store answered, and so is a `flush` of it (item 1 of
    /// the architect's 8083933200 on #519). `false`, and nothing changed,
    /// when the run is not under `held`, or `held` was lost.
    pub fn leave_claim(&self, run_id: &str, held: &Held) -> bool {
        let mut claims = lock(&self.shared.claims);
        let under = claims
            .under
            .get(run_id)
            .is_some_and(|claim| claim.held == *held && !claim.lost);
        if under {
            claims.under.remove(run_id);
            let own = OwnRow::Held(held.clone());
            let runner = claims
                .runners
                .get_mut(run_id)
                .into_iter()
                .flatten()
                .find(|runner| runner.row.as_ref().is_some_and(|row| row.own == own));
            let runner = runner.map(|runner| {
                runner.row = None;
                runner.id
            });
            claims.leaving.push(Leaving {
                run_id: run_id.to_owned(),
                runner,
                own,
                refused: false,
                items: Vec::new(),
            });
        }
        under
    }

    /// `runner`, a live run that stored its row, is about to claim it: what
    /// it queued already is still written while the row is untaken
    /// ([`flush_leaving`](Self::flush_leaving) waits for it), and what it
    /// journals from here is held until the store answered: written under
    /// the claim ([`under_claim`](Self::under_claim)), dropped, or written as
    /// before ([`settle_row`](Self::settle_row)). `false`, and nothing
    /// changed, when `runner` has no row, or it was lost.
    pub fn leave_row(&self, runner: &Claimer) -> bool {
        let (run_id, id) = (runner.0.run_id.as_str(), runner.0.id);
        let mut claims = lock(&self.shared.claims);
        let row = claims
            .row_mut(run_id, id)
            .and_then(|row| row.take_if(|row| !row.lost));
        let Some(row) = row else {
            return false;
        };
        claims.leaving.push(Leaving {
            run_id: run_id.to_owned(),
            runner: Some(id),
            own: row.own,
            refused: false,
            items: Vec::new(),
        });
        true
    }

    /// Ends what [`leave_row`](Self::leave_row) started, when the store did
    /// not give `runner` its row: another claim has it (`lost`), or the store
    /// did not say, and the row is as it was. Nothing, when the claim ended
    /// it already.
    pub fn settle_row(&self, runner: &Claimer, lost: bool) {
        let (run_id, id) = (runner.0.run_id.as_str(), runner.0.id);
        let mut claims = lock(&self.shared.claims);
        let at = claims
            .leaving
            .iter()
            .position(|leaving| leaving.run_id == run_id && leaving.runner == Some(id));
        let Some(left) = at.map(|at| claims.leaving.remove(at)) else {
            return;
        };
        let lost = lost || left.refused;
        if let Some(row) = claims.row_mut(run_id, id) {
            *row = Some(RunnerRow {
                own: left.own.clone(),
                lost,
            });
        }
        let how = if lost {
            Settled::Dropped
        } else {
            Settled::Under(Some(left.own))
        };
        self.settle(run_id, left.items, &how);
    }

    /// Ends what [`leave_claim`](Self::leave_claim) started, with how the
    /// store answered: what the run journaled meanwhile is written, in
    /// order, or dropped. A decision dropped is an error to its caller, so
    /// its call is not sent. With no claim of the run being let go of,
    /// [`LetGo::Lost`] marks `held` lost, and [`LetGo::Removed`] tells a
    /// runner that let go of it before that its row is gone. The others do
    /// nothing.
    pub fn settle_claim(&self, run_id: &str, held: &Held, how: LetGo) {
        let own = OwnRow::Held(held.clone());
        let mut claims = lock(&self.shared.claims);
        let at = claims
            .leaving
            .iter()
            .position(|leaving| leaving.run_id == run_id && leaving.own == own);
        let left = at.map(|at| claims.leaving.remove(at));
        // The store refused a record of the claim already: it is lost, also
        // when the store did not answer the claimer.
        let how = match &left {
            Some(left) if left.refused => LetGo::Lost,
            _ => how,
        };
        let leaver = left.as_ref().and_then(|left| left.runner);
        for runner in claims.runners.get_mut(run_id).into_iter().flatten() {
            let leaves = Some(runner.id) == leaver;
            match how {
                LetGo::Removed if runner.left.as_ref() == Some(&own) => runner.left = None,
                LetGo::Left if leaves => runner.left = Some(own.clone()),
                // It has its row again, or knows that it lost it.
                LetGo::Kept | LetGo::Lost if leaves => {
                    runner.row = Some(RunnerRow {
                        own: own.clone(),
                        lost: how == LetGo::Lost,
                    });
                }
                _ => {}
            }
        }
        let items = left.map(|left| left.items);
        match how {
            LetGo::Removed | LetGo::Left => {}
            LetGo::Lost => {
                claims.lose(run_id, held);
                for row in claims.rows_of(run_id, &own).flatten() {
                    row.lost = true;
                }
            }
            // With no claimer left at work, what was queued still carries
            // the claim, and nothing more comes.
            LetGo::Kept if items.is_some() && claims.at_work.contains_key(run_id) => {
                claims
                    .under
                    .entry(run_id.to_owned())
                    .or_insert_with(|| RunClaim {
                        held: held.clone(),
                        lost: false,
                    });
            }
            LetGo::Kept => {}
        }
        let how = match how {
            LetGo::Removed => Settled::Under(None),
            LetGo::Left => Settled::Refused,
            LetGo::Kept => Settled::Under(Some(own)),
            LetGo::Lost => Settled::Dropped,
        };
        self.settle(run_id, items.unwrap_or_default(), &how);
    }

    /// Queues `items`, what a runner of run `run_id` journaled while the
    /// store had not answered it, or drops or refuses them, as the answer was
    /// `how`. Only its records: whatever else waits with them is queued.
    /// The caller holds the claims' lock, so nothing comes between.
    fn settle(&self, run_id: &str, items: Vec<(Item, bool)>, how: &Settled) {
        let mut freed = 0;
        for (item, holds_slot) in items {
            // What waits beside the records, a flush or a `forget`, goes on in
            // order whatever becomes of them: a flush may be another run's.
            let item = match (item, how) {
                (Item::Record { body, .. }, Settled::Refused) => {
                    self.shared.refuse(run_id, body, holds_slot, LEFT);
                    continue;
                }
                (Item::Record { body, .. }, Settled::Dropped) => {
                    if let Body::Decision(_, done) = body {
                        let _ = done.send(Err(format!("another claim took run {run_id}")));
                    }
                    freed += usize::from(holds_slot);
                    continue;
                }
                (
                    Item::Record {
                        run_id,
                        at_ms,
                        body,
                        runner,
                        ..
                    },
                    Settled::Under(own),
                ) => Item::Record {
                    run_id,
                    at_ms,
                    body,
                    runner,
                    own: own.clone().map(Box::new),
                },
                (item, _) => item,
            };
            self.shared.push(item, holds_slot);
        }
        self.shared.slots.add_permits(freed);
    }

    /// A claimer of run `run_id` starts work: taken before it claims the
    /// run's row, and dropped once it can journal nothing more for the run.
    /// What this journal knows of the run's claim, that it was lost among
    /// it, stays until every claimer of the run here is dropped, so a
    /// claimer that lost its run never writes (A of the architect's
    /// 8085417356 on #519), and what is kept is bounded by the claimers at
    /// work.
    pub fn claimer(&self, run_id: &str) -> Claimer {
        let mut claims = lock(&self.shared.claims);
        *claims.at_work.entry(run_id.to_owned()).or_default() += 1;
        let id = claims.next;
        claims.next += 1;
        claims
            .runners
            .entry(run_id.to_owned())
            .or_default()
            .push(AtWork {
                id,
                row: None,
                left: None,
            });
        Claimer(Arc::new(Working {
            shared: self.shared.clone(),
            run_id: run_id.to_owned(),
            id,
        }))
    }

    /// The runs this journal keeps a claim of, held or lost: what `serve`'s
    /// test hook `held.json` reports as `row_claim`.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn claimed_run_ids(&self) -> Vec<String> {
        lock(&self.shared.claims).under.keys().cloned().collect()
    }

    /// This process's claimer of run `run_id` let go of it. If it has a row
    /// still, the store does too, so it writes nothing more: another claim
    /// may have the row by then. If its run never had one, or it removed it,
    /// its records are written under no claim, as before. A lost claim stays:
    /// whatever of its claimer comes late is refused too, until its claimer is
    /// dropped ([`claimer`](Self::claimer)) or this process claims the run
    /// again. Not [`forget`](Self::forget)'s to do: a new
    /// claimer forgets what an older one kept, right after its own claim.
    ///
    /// In a runner's scope, that runner lets go of its own row, and a newer
    /// claim of the run stays (#544).
    pub fn let_go(&self, run_id: &str) {
        let runner = self.runner_here(run_id).map(|runner| runner.0.id);
        let mut claims = lock(&self.shared.claims);
        let own = runner.map(|id| {
            let mut runners = claims.runners.get_mut(run_id).into_iter().flatten();
            runners
                .find(|runner| runner.id == id)
                .and_then(AtWork::let_go)
        });
        let claim = claims.under.get(run_id);
        let claim = claim.filter(|claim| {
            let mine = |own: &Option<OwnRow>| match own {
                Some(OwnRow::Held(held)) => claim.held == *held,
                _ => false,
            };
            !claim.lost && own.as_ref().is_none_or(mine)
        });
        if claim.is_some() {
            claims.under.remove(run_id);
        }
        if runner.is_none() {
            for runner in claims.runners.get_mut(run_id).into_iter().flatten() {
                runner.let_go();
            }
        }
    }

    /// The claimer that holds `held` ended run `run_id` and kept its answer
    /// on the row, so it writes nothing more of the run. A newer claim of this
    /// process, and a claim that was lost, stay.
    pub fn end_claim(&self, run_id: &str, held: &Held) {
        self.shared.leave(run_id, &OwnRow::Held(held.clone()));
    }

    /// Whether the claim this process had on run `run_id` was lost: the
    /// store dropped a record written under it, or refused it another
    /// write, because another claim has the row. In a runner's scope, whether
    /// that runner lost its own row, whatever became of a newer one (#544).
    pub fn claim_lost(&self, run_id: &str) -> bool {
        let runner = self.runner_here(run_id).map(|runner| runner.0.id);
        let claims = lock(&self.shared.claims);
        if let Some(row) = runner.and_then(|id| claims.row(run_id, id)) {
            return row.lost;
        }
        claims.under.get(run_id).is_some_and(|claim| claim.lost)
    }

    /// Records that run `run_id` changed to `state` (APP-006). Does not wait
    /// for the store; waits only while the queue is full.
    pub async fn run_state(&self, run_id: &str, state: RunStateKind) {
        self.enqueue(run_id.to_owned(), Body::RunState(state)).await;
    }

    /// Records that a call of a resumed run was answered from its recorded
    /// result. Does not wait for the store; waits only while the queue is
    /// full.
    pub async fn replayed(&self, replayed: Replayed) {
        let run_id = replayed.run_id.clone();
        self.enqueue(run_id, Body::Replayed(Box::new(replayed)))
            .await;
    }

    /// Whether `entry`, a `read_output` entry of run `run_id`, records read
    /// `sequence` of `handle` from `offset` for at most `limit` bytes, as
    /// this journal redacts ([`records_read`]).
    pub fn records_read(
        &self,
        entry: &Entry,
        run_id: &str,
        sequence: u64,
        handle: &str,
        offset: u64,
        limit: u64,
    ) -> bool {
        records_read(&self.config, entry, run_id, sequence, handle, offset, limit)
    }

    /// Whether `entry`, a `call` entry of run `run_id`, records call
    /// `sequence` to `tool` with `arguments`, as this journal redacts and
    /// MACs ([`records_call`]).
    pub fn records_call(
        &self,
        entry: &Entry,
        run_id: &str,
        sequence: u64,
        tool: &str,
        arguments: &Value,
    ) -> bool {
        records_call(&self.config, entry, run_id, sequence, tool, arguments)
    }

    /// How long one store write may take before it fails the run
    /// (`[journal] write_timeout`, [`JournalConfig::write_timeout`]), as
    /// the writer has it: what a retry's wait for a suspending call is
    /// bounded by (#429).
    pub fn write_timeout(&self) -> Duration {
        self.config.write_timeout.unwrap_or(DEFAULT_WRITE_TIMEOUT)
    }

    /// How many hot-path writes found the queue full and waited for a slot
    /// (the full-queue metric).
    pub fn queue_waits(&self) -> u64 {
        self.shared.queue_waits.load(Ordering::Relaxed)
    }

    /// How many redacted calls, rejected calls, decisions and results were
    /// written with no MAC key, so with neither a hash nor a MAC of their
    /// arguments or result (#70). Startup refuses redaction without the MAC key (#60), so any
    /// count is a bug: a bug metric, which OPS-003 exports as
    /// `callgate_journal_redacted_without_mac_key_total`.
    pub fn redacted_without_mac_key(&self) -> u64 {
        self.shared.redacted_without_mac_key.load(Ordering::Relaxed)
    }

    /// Waits until every record queued before this call is stored: a
    /// barrier over the whole journal, for a caller that acts for no one
    /// run. Reports each run whose records could not be stored since the
    /// last flush: the first eight by their ids, and how many more; of those
    /// that have ended since, the first, and how many more. It takes nothing
    /// from the run: [`flush_run`](Self::flush_run) still tells it, whoever
    /// flushed in between (#468). A caller that acts for one run uses that.
    pub async fn flush(&self) -> Result<(), JournalError> {
        self.stored_all(|_| true).await?;
        let mut failed: Vec<String> = Vec::new();
        {
            let mut runs = lock(&self.shared.failed_runs);
            let mut unreported: Vec<(&String, &mut FailedRun)> = runs
                .iter_mut()
                .filter(|(_, failure)| !failure.reported)
                .collect();
            unreported.sort_unstable_by_key(|(run_id, _)| *run_id);
            let more = unreported.len().saturating_sub(FAILED_RUNS_NAMED);
            for (n, (run_id, failure)) in unreported.into_iter().enumerate() {
                failure.reported = true;
                if n < FAILED_RUNS_NAMED {
                    failed.push(failure.report(run_id));
                }
            }
            if more > 0 {
                failed.push(format!("and {more} more"));
            }
        }
        let (ended, more) = std::mem::take(&mut *lock(&self.shared.ended_unreported));
        failed.extend(ended);
        if more > 0 {
            failed.push(format!("and {more} more ended runs"));
        }
        if failed.is_empty() {
            return Ok(());
        }
        Err(JournalError::failed(failed.join("; ")))
    }

    /// [`flush_run`](Self::flush_run) for a claimer that lets go of its run
    /// ([`leave_claim`](Self::leave_claim)): it waits for what was queued
    /// before, and not for records held until a claimer, itself among them,
    /// let go. A lost claim is no error here: the store says so when the
    /// claimer's row is written.
    pub async fn flush_leaving(&self, run_id: &str) -> Result<(), JournalError> {
        self.stored_all(|_| false).await?;
        self.stored_whole(run_id)
    }

    /// The wait of [`flush_leaving`](Self::flush_leaving), reporting
    /// nothing.
    pub async fn wait_leaving(&self) {
        let _ = self.stored_all(|_| false).await;
    }

    /// Why run `run_id` is not writable, when a record of it was refused.
    fn stored_whole(&self, run_id: &str) -> Result<(), JournalError> {
        match lock(&self.shared.failed_runs).get(run_id) {
            Some(failure) => Err(JournalError::failed(format!(
                "the journal could not store a record of run {run_id}: {}",
                failure.message
            ))),
            None => Ok(()),
        }
    }

    /// Waits until every record queued before this call is stored, or
    /// failed, and those held for a run `held_too` names, whose claimer
    /// lets go of it now. An error, at once, when the writer has ended or
    /// ends meanwhile: no one knows what of them is stored.
    async fn stored_all(&self, held_too: impl Fn(&str) -> bool) -> Result<(), JournalError> {
        let mut waits = Vec::new();
        {
            let mut claims = lock(&self.shared.claims);
            // Once the writer has ended nothing is held for a claimer, so
            // the one flush goes to the queue, which drops it.
            for leaving in &mut claims.leaving {
                if held_too(&leaving.run_id) && !leaving.items.is_empty() {
                    let (done, wait) = oneshot::channel();
                    leaving.items.push((Item::Flush(done), false));
                    waits.push(wait);
                }
            }
            let (done, wait) = oneshot::channel();
            self.shared.push(Item::Flush(done), false);
            waits.push(wait);
        }
        for wait in waits {
            wait.await
                .map_err(|_| JournalError::failed(WRITER_STOPPED))?;
        }
        Ok(())
    }

    /// Waits until every record queued before this call is stored, or
    /// failed, and reports nothing: what the store holds, read after it,
    /// says what was stored (APP-008: a plan's answer counts only once its
    /// record is in the run's chain as the store holds it, the delta read
    /// of #444 at `4d07f52c`). A store error stays for the next
    /// [`flush`](Self::flush) to report, and the run's mark for
    /// [`ensure_writable`](Self::ensure_writable).
    pub async fn wait_stored(&self) {
        let _ = self.stored_all(|_| true).await;
    }

    /// Waits until every record queued before this call is stored, as
    /// [`flush`](Self::flush) does, and says whether every record of run
    /// `run_id` was ([`ensure_writable`](Self::ensure_writable)), with the
    /// store's message, every time it is asked until the run's end is
    /// stored. Another run's failure is not told here (#468): a stored run
    /// is released only once its own records are stored (#383).
    pub async fn flush_run(&self, run_id: &str) -> Result<(), JournalError> {
        self.stored_all(|held| held == run_id).await?;
        self.ensure_writable(run_id)
    }

    /// Stores every record queued so far ([`flush`](Self::flush)), then
    /// closes the store, so a SQLite journal is checkpointed and its `-wal`
    /// and `-shm` files are gone when this returns (#131). Dropping the
    /// journal does not promise that. A record after this is not stored:
    /// its run fails `ensure_writable`.
    pub async fn close(&self) -> Result<(), JournalError> {
        let flushed = self.flush().await;
        self.store.close().await;
        flushed
    }

    /// Every stored entry of `run_id`, in order. An entry that does not
    /// decode fails it as [`JournalError::is_undecodable`] (#498).
    pub async fn entries(&self, run_id: &str) -> Result<Vec<Entry>, JournalError> {
        self.store
            .entries(run_id)
            .await
            .map_err(|e| JournalError::of_store(&e))
    }

    /// Every stored entry of `run_id` that decodes, in order, and how many
    /// did not ([`Store::entries_decoded`], #498).
    pub async fn entries_decoded(&self, run_id: &str) -> Result<DecodedEntries, JournalError> {
        self.store
            .entries_decoded(run_id)
            .await
            .map_err(|e| JournalError::of_store(&e))
    }

    /// `Err(journal_error)` once a record of `run_id` was not stored (a store
    /// error, a timeout, or a decision with no call record before it), and
    /// for every run once the writer has ended: which records went with it is
    /// not known. The run manager checks this before each dispatch: no audit,
    /// no action.
    pub fn ensure_writable(&self, run_id: &str) -> Result<(), JournalError> {
        if self.shared.writer_gone() {
            return Err(JournalError::failed(WRITER_STOPPED));
        }
        self.stored_whole(run_id)?;
        if self.claim_lost(run_id) {
            Err(JournalError::failed(format!(
                "another claim took run {run_id}, so nothing more of it is recorded here"
            )))
        } else {
            Ok(())
        }
    }

    /// Queues a hot-path record its run's own runner journals, once a slot
    /// is free: under its runner's own row ([`as_runner`](Self::as_runner)).
    async fn enqueue(&self, run_id: String, body: Body) {
        self.take_slot().await;
        self.shared
            .queue_claimed(run_id, self.config.now_ms(), body, true);
    }

    /// Queues a hot-path record that no claimer of its run writes, once a
    /// slot is free: under no claim, whoever has the run's row (item 4 of
    /// the architect's 8083933200 on #519).
    async fn enqueue_unclaimed(&self, run_id: String, body: Body) {
        self.take_slot().await;
        let item = Item::Record {
            runner: None,
            own: None,
            run_id,
            at_ms: self.config.now_ms(),
            body,
        };
        self.shared.push(item, true);
    }

    /// Takes a queue slot, waiting (without blocking the thread) while there
    /// is none. The writer returns the slot when it takes the record.
    async fn take_slot(&self) {
        let permit = match self.shared.slots.try_acquire() {
            Ok(permit) => permit,
            Err(_) => {
                self.queue_was_full();
                match self.shared.slots.acquire().await {
                    Ok(permit) => permit,
                    // Closed: the writer has ended, so what the caller
                    // pushes is dropped and its run is not writable.
                    Err(_) => return,
                }
            }
        };
        permit.forget();
    }

    /// Counts a full-queue wait, and logs a warning at most once per
    /// [`QUEUE_WARNING_INTERVAL`].
    fn queue_was_full(&self) {
        self.shared.queue_waits.fetch_add(1, Ordering::Relaxed);
        let mut warning = lock(&self.shared.queue_warning);
        let (last, waits) = &mut *warning;
        *waits += 1;
        if last.is_none_or(|at| at.elapsed() >= QUEUE_WARNING_INTERVAL) {
            // `waits` counts the waits since the last warning.
            tracing::warn!(
                capacity = self.shared.capacity,
                waits = *waits,
                "journal queue full: hot-path writes waited for the journal writer",
            );
            *last = Some(Instant::now());
            *waits = 0;
        }
    }
}

/// The runs a journal holds state for (#393, criterion 4): the writer's
/// chain states, the failure marks, and the writer's unmatched calls and
/// asks. For tests.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HeldRuns {
    /// Runs whose chain state (next index, last hash) the writer keeps.
    chains: usize,
    /// Runs marked failed (`failed_runs`).
    failed_runs: usize,
    /// Runs with call records the writer keeps for their decision
    /// (`unmatched_calls`).
    unmatched_calls: usize,
    /// Runs with asks the writer keeps for their answer (`asked`).
    asked: usize,
}

#[cfg(test)]
impl Journal {
    /// What the journal holds for runs once every record queued before this
    /// call is written. A stub for #393's failing test: the builder reports
    /// the writer's state.
    async fn held_runs(&self) -> HeldRuns {
        let (done, held) = oneshot::channel();
        self.shared.push(Item::Held(done), false);
        held.await.expect("the writer answers")
    }
}

#[cfg(feature = "test-hooks")]
impl Journal {
    /// The runs the writer keeps any state for (a chain, an end, unmatched
    /// calls or asks), once every record queued before this call is
    /// written: what `serve`'s test hook `held.json` reports as `writer`
    /// (C of the architect's review of #396 at `d3c445c1`). Empty when the
    /// writer is gone.
    pub async fn held_run_ids(&self) -> Vec<String> {
        let (done, held) = oneshot::channel();
        self.shared.push(Item::HeldIds(done), false);
        held.await.unwrap_or_default()
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        lock(&self.shared.queue).closed = true;
        self.shared.wake.notify_one();
    }
}

#[async_trait]
impl DecisionLog for Journal {
    async fn record(&self, decision: &Decision) -> Result<(), LogError> {
        let (done, stored) = oneshot::channel();
        self.shared.queue_claimed(
            decision.run_id.clone(),
            self.config.now_ms(),
            Body::Decision(Box::new(decision.clone()), done),
            false,
        );
        match stored.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(message)) => Err(LogError::new(message)),
            Err(_) => Err(LogError::new(WRITER_STOPPED)),
        }
    }
}

// --- the writer -------------------------------------------------------------------------

struct Writer {
    shared: Arc<Shared>,
    store: Arc<dyn Store>,
    write_timeout: Duration,
    config: JournalConfig,
    /// Per run: the next index and the last hash, once known. A cache of
    /// the store's heads: another process may append to a run too, and an
    /// append the store refuses because an index is taken rebuilds the
    /// run's records on the stored head (#393). Dropped once the run's
    /// `run_finished` or `suspended` state is stored.
    chains: HashMap<String, (u64, Option<String>)>,
    /// The runs whose chain has its `run_finished`: a `run_state` queued
    /// after it is dropped, so no state follows a run's end (point 2 of the
    /// re-check of #368).
    finished: std::collections::HashSet<String>,
    /// The most runs `chains` keeps between writes ([`MAX_CHAINS`]).
    max_chains: usize,
    /// Per run: call records no decision has used yet, by the runner that
    /// made each and its sequence: two runners of one run make the same
    /// call, and a decision is about its own runner's (#544).
    unmatched_calls: HashMap<String, HashMap<(Option<u64>, u64), Unmatched>>,
    /// Per run: the calls whose ask waits for its answer, by the ask's
    /// decision id.
    asked: HashMap<String, HashMap<String, Asked>>,
}

/// A call record that waits for its decision: what the decision must be
/// about, and how it refers to the call's arguments.
struct Unmatched {
    tool: String,
    /// The plain args hash.
    args_hash: String,
    args: CallArgs,
}

/// An ask that waits for its answer: who asked, and the ask's call.
struct Asked {
    runner: Option<u64>,
    args: CallArgs,
    sequence: u64,
}

/// How a decision refers to its call's arguments.
#[derive(Clone)]
enum CallArgs {
    /// By the plain args hash.
    Plain,
    /// By the call's `args_mac` (`None` without a MAC key), never the plain
    /// hash: the call was redacted.
    Redacted(Option<String>),
}

/// A record as the writer takes it from the queue ([`Item::Record`]).
struct Queued {
    run_id: String,
    at_ms: u64,
    body: Body,
    runner: Option<u64>,
    own: Option<Box<OwnRow>>,
}

/// One run's entries and sealed results in a batch, and the decisions
/// waiting for them.
struct Group {
    run_id: String,
    /// The row the group is written under, its runner's own, if it has one.
    own: Option<OwnRow>,
    entries: Vec<Entry>,
    results: Vec<SealedResult>,
    waiting: Vec<Stored>,
}

/// `run_id`'s group in `groups` for records written under `own`: its
/// last one, or one added at the end when it has none yet or its last is
/// under another row, so the run's records stay in order.
fn group_of<'a>(groups: &'a mut Vec<Group>, run_id: &str, own: Option<&OwnRow>) -> &'a mut Group {
    let last = groups.iter().rposition(|g| g.run_id == run_id);
    let position = match last.filter(|&at| groups[at].own.as_ref() == own) {
        Some(position) => position,
        None => {
            groups.push(Group {
                run_id: run_id.to_owned(),
                own: own.cloned(),
                entries: Vec::new(),
                results: Vec::new(),
                waiting: Vec::new(),
            });
            groups.len() - 1
        }
    };
    &mut groups[position]
}

impl Writer {
    async fn run(mut self) {
        loop {
            let next = {
                let mut queue = lock(&self.shared.queue);
                if queue.items.is_empty() {
                    if queue.closed {
                        return;
                    }
                    None
                } else {
                    let freed = std::mem::take(&mut queue.records);
                    Some((queue.items.drain(..).collect::<Vec<_>>(), freed))
                }
            };
            // A push between the check above and this wait leaves a permit in
            // `wake`, so it is not missed.
            let Some((items, freed)) = next else {
                self.shared.wake.notified().await;
                continue;
            };
            // The records are out of the queue: their slots are free again.
            self.shared.slots.add_permits(freed);

            let mut segment = Vec::new();
            for item in items {
                match item {
                    Item::Record {
                        run_id,
                        at_ms,
                        body,
                        runner,
                        own,
                    } => segment.push(Queued {
                        run_id,
                        at_ms,
                        body,
                        runner,
                        own,
                    }),
                    Item::Flush(done) => {
                        self.write(std::mem::take(&mut segment)).await;
                        let _ = done.send(());
                    }
                    Item::Forget(run_id) => {
                        self.write(std::mem::take(&mut segment)).await;
                        self.drop_run(&run_id);
                    }
                    #[cfg(test)]
                    Item::Held(done) => {
                        self.write(std::mem::take(&mut segment)).await;
                        let _ = done.send(self.held());
                    }
                    #[cfg(feature = "test-hooks")]
                    Item::HeldIds(done) => {
                        self.write(std::mem::take(&mut segment)).await;
                        let mut runs: std::collections::BTreeSet<String> =
                            self.chains.keys().cloned().collect();
                        runs.extend(self.finished.iter().cloned());
                        runs.extend(self.unmatched_calls.keys().cloned());
                        runs.extend(self.asked.keys().cloned());
                        let _ = done.send(runs.into_iter().collect());
                    }
                }
            }
            self.write(segment).await;
        }
    }

    /// Builds and stores the entries of `records`, one append per run, and
    /// per claim the run's records are written under.
    async fn write(&mut self, records: Vec<Queued>) {
        let ends = |body: &Body| matches!(body, Body::Result(_) | Body::RunFinished(_));
        if (!records.is_empty() && hold::hold_if_asked(hold::WRITER_PANIC).await)
            || (records.iter().any(|record| ends(&record.body))
                && hold::hold_if_asked(hold::WRITER_PANIC_END).await)
        {
            panic!("the journal's writer panics, as a test asked");
        }
        #[cfg(feature = "test-hooks")]
        hold_approval_storing(&records).await;
        let writers: HashSet<(String, u64)> = records
            .iter()
            .filter_map(|record| Some((record.run_id.clone(), record.runner?)))
            .collect();
        let mut groups: Vec<Group> = Vec::new();
        for record in records {
            let Queued {
                run_id,
                at_ms,
                body,
                runner,
                own,
            } = record;
            // A sealed result is a row of `results`, not an entry: it needs
            // no chain.
            if let Body::Recorded(row) = body {
                group_of(&mut groups, &run_id, own.as_deref())
                    .results
                    .push(row);
                continue;
            }
            // An admission, not an entry.
            if let Body::Readmit(call) = body {
                let hash = args_hash(&call.arguments);
                let args = self.call_args(&call);
                self.admit_decision(&call, runner, &hash, args);
                continue;
            }
            if !self.chains.contains_key(&run_id) {
                // Every stored entry's place, and the end among those that
                // decode: a run whose chain holds an entry that does not
                // decode can still be ended (#498).
                let stored = self
                    .within_timeout(self.store.entries_decoded(&run_id))
                    .await;
                match stored {
                    Ok(stored) => {
                        let state = stored
                            .head
                            .map_or((0, None), |(index, hash)| (index + 1, Some(hash)));
                        self.chains.insert(run_id.clone(), state);
                        if stored
                            .entries
                            .iter()
                            .any(|entry| entry.kind == EntryKind::RunFinished)
                        {
                            self.finished.insert(run_id.clone());
                        }
                    }
                    Err(error) => {
                        let message = error.to_string();
                        self.fail(&run_id, &message);
                        if let Body::Decision(_, done) = body {
                            let _ = done.send(Err(message));
                        }
                        continue;
                    }
                }
            }
            // A state queued after the run's end (a stop that read the run
            // as waiting just before a join ended it) is dropped.
            if matches!(body, Body::RunState(_)) && self.finished.contains(&run_id) {
                continue;
            }
            let Some((kind, data, waiting)) = self.entry_data(&run_id, at_ms, body, runner) else {
                continue;
            };
            if kind == EntryKind::RunFinished {
                self.finished.insert(run_id.clone());
            }
            let (index, prev_hash) = self.chains.get(&run_id).cloned().unwrap_or((0, None));
            let hash = entry_hash(&run_id, index, kind, &data, prev_hash.as_deref());
            self.chains
                .insert(run_id.clone(), (index + 1, Some(hash.clone())));
            let entry = Entry {
                run_id: run_id.clone(),
                index,
                kind,
                data,
                prev_hash,
                hash,
            };
            let group = group_of(&mut groups, &run_id, own.as_deref());
            group.entries.push(entry);
            group.waiting.extend(waiting);
        }

        // Runs with a group of this batch that was not stored: their later
        // groups were built on its entries, so they are built again.
        let mut unstored: HashSet<String> = HashSet::new();
        for mut group in groups {
            let mut result = if unstored.contains(&group.run_id) {
                match self.rebuild(&mut group).await {
                    Ok(()) if group.entries.is_empty() && group.results.is_empty() => Ok(true),
                    Ok(()) => self.append(&group).await,
                    Err(error) => Err(error),
                }
            } else {
                self.append(&group).await
            };
            // Another process appended to the run after this one read its
            // head (#393): the group is built again on the stored head, once.
            // Any other failure, or a second one, fails the run.
            if result.as_ref().is_err_and(StoreError::is_index_taken) {
                // Its later groups were built on the same old head.
                unstored.insert(group.run_id.clone());
                result = match self.rebuild(&mut group).await {
                    // Nothing left to store: the group held only states of
                    // a run another process ended meanwhile (#368).
                    Ok(()) if group.entries.is_empty() && group.results.is_empty() => Ok(true),
                    Ok(()) => {
                        tracing::info!(
                            run_id = %group.run_id,
                            "a record of run {} was built on a head another process stored",
                            group.run_id
                        );
                        self.append(&group).await
                    }
                    Err(error) => Err(error),
                };
            }
            let result = match result {
                Ok(true) => Ok(()),
                // Another claim took the run's row (#435): the store holds
                // nothing of the group, and what is cached of the run's
                // chain is read again.
                Ok(false) => {
                    tracing::warn!(
                        run_id = %group.run_id,
                        records = group.entries.len() + group.results.len(),
                        "another claim took run {}; its records here are dropped",
                        group.run_id
                    );
                    self.chains.remove(&group.run_id);
                    self.finished.remove(&group.run_id);
                    unstored.insert(group.run_id.clone());
                    if let Some(own) = &group.own {
                        lock(&self.shared.claims).refused(&group.run_id, own);
                    }
                    let message = format!("another claim took run {}", group.run_id);
                    for done in group.waiting {
                        let _ = done.send(Err(message.clone()));
                    }
                    continue;
                }
                Err(error) => Err(error.to_string()),
            };
            match &result {
                Err(message) => {
                    // Not stored, or not known to be: the cached chain state
                    // may be wrong now; reload it from the store next time.
                    // Whether the run has its `run_finished` is reloaded with
                    // it, from what the store holds (the re-check of #368 at
                    // `4cf7ae16`): a `run_state` is dropped only after an end
                    // that was stored.
                    self.chains.remove(&group.run_id);
                    self.finished.remove(&group.run_id);
                    unstored.insert(group.run_id.clone());
                    self.fail(&group.run_id, message);
                }
                Ok(()) => self.forget(&group),
            }
            for done in group.waiting {
                let _ = done.send(result.clone());
            }
        }
        self.let_ended_go(writers);
        // A cache, cleared only between writes: never while a group is
        // built or waits to be appended (ruling 1 on #393). Which runs have
        // their `run_finished` is read from the store with each chain, so it
        // goes with them (#368).
        if self.chains.len() > self.max_chains {
            self.chains.clear();
            self.finished.clear();
        }
    }

    /// Stores `group`'s entries and results, all or none: `false`, and
    /// nothing stored, when the claim it is written under no longer holds
    /// its run's row.
    async fn append(&self, group: &Group) -> Result<bool, StoreError> {
        let (entries, results) = (&group.entries, &group.results);
        match &group.own {
            Some(own) => {
                self.within_timeout(self.store.append_held(&group.run_id, entries, results, own))
                    .await
            }
            None => self
                .within_timeout(self.store.append_with_results(entries, results))
                .await
                .map(|()| true),
        }
    }

    /// Builds `group`'s entries again on the run's head as the store holds
    /// it: each entry's index, `prev_hash` and hash, its data unchanged.
    /// When the stored chain holds the run's `run_finished`, written by
    /// another process meanwhile, the group's `run_state` entries are dropped
    /// first, since no state follows a run's end (point 2 of the re-check of
    /// #368), and the run is marked finished; its other records are built on
    /// the head after the end, as any record of another process is (#393).
    async fn rebuild(&mut self, group: &mut Group) -> Result<(), StoreError> {
        let stored = self
            .within_timeout(self.store.entries_decoded(&group.run_id))
            .await?;
        if stored
            .entries
            .iter()
            .any(|entry| entry.kind == EntryKind::RunFinished)
        {
            group
                .entries
                .retain(|entry| entry.kind != EntryKind::RunState);
            self.finished.insert(group.run_id.clone());
        }
        let (mut index, mut prev_hash) = stored
            .head
            .map_or((0, None), |(index, hash)| (index + 1, Some(hash)));
        for entry in &mut group.entries {
            let hash = entry_hash(
                &entry.run_id,
                index,
                entry.kind,
                &entry.data,
                prev_hash.as_deref(),
            );
            entry.index = index;
            entry.prev_hash = prev_hash;
            entry.hash = hash.clone();
            prev_hash = Some(hash);
            index += 1;
        }
        self.chains.insert(group.run_id.clone(), (index, prev_hash));
        Ok(())
    }

    /// Drops what the writer keeps for `group`'s run once the group, now
    /// stored, ends or suspends it (#393, criterion 4): its chain state,
    /// which its next record reads from the store again, and, once its
    /// `run_finished` is stored, its failure mark. A stored suspension
    /// keeps the mark (ruling 3 on #393).
    fn forget(&mut self, group: &Group) {
        let finished = group
            .entries
            .iter()
            .any(|entry| entry.kind == EntryKind::RunFinished);
        let suspended = group.entries.iter().any(|entry| {
            entry.kind == EntryKind::RunState
                && entry.data["state"] == RunStateKind::Suspended.as_str()
        });
        if finished || suspended {
            self.chains.remove(&group.run_id);
            // Read from the store again with the chain (#368): a `run_state`
            // queued after the stored end still finds it there.
            self.finished.remove(&group.run_id);
        }
        if finished {
            // Whichever runner made them: no call of an ended run is matched.
            self.unmatched_calls.remove(&group.run_id);
            self.asked.remove(&group.run_id);
            let failure = lock(&self.shared.failed_runs).remove(&group.run_id);
            if let Some(failure) = failure.filter(|failure| !failure.reported) {
                let mut ended = lock(&self.shared.ended_unreported);
                if ended.0.is_none() {
                    ended.0 = Some(failure.report(&group.run_id));
                } else {
                    ended.1 += 1;
                }
            }
            if let Some(own) = &group.own {
                self.shared.leave(&group.run_id, own);
            }
        }
    }

    /// After each write, whatever became of its records: stored, dropped or
    /// refused. The writer keeps nothing of a run whose stored chain has its
    /// end, which no later record would let go of (a state dropped behind
    /// the end has no group). And it keeps no call of a runner that writes
    /// nothing more: one that lost its row or let go of it, or is done
    /// (`writers` are the runners of the write's records). Nothing would
    /// ever match those calls (#544).
    fn let_ended_go(&mut self, writers: HashSet<(String, u64)>) {
        for run_id in std::mem::take(&mut self.finished) {
            self.drop_run(&run_id);
        }
        for (run_id, id) in writers {
            if !lock(&self.shared.claims).writes(&run_id, id) {
                self.drop_calls(&run_id, Some(id));
            }
        }
    }

    /// Drops what the writer keeps for run `run_id` ([`Journal::forget`]):
    /// its chain state, its unmatched calls and its asks. Its failure mark
    /// stays (ruling 3 on #393).
    fn drop_run(&mut self, run_id: &str) {
        self.chains.remove(run_id);
        self.finished.remove(run_id);
        self.unmatched_calls.remove(run_id);
        self.asked.remove(run_id);
    }

    /// Whether runner `runner` of run `run_id` lost its own row.
    fn lost(&self, run_id: &str, runner: Option<u64>) -> bool {
        let claims = lock(&self.shared.claims);
        runner
            .and_then(|id| claims.row(run_id, id))
            .is_some_and(|row| row.lost)
    }

    /// Runner `runner` suspended or ended run `run_id`: nothing kept of its
    /// calls is read again. Another runner of the run at work here keeps its
    /// own: it has the row now, and this one's record is refused (#544).
    fn drop_calls(&mut self, run_id: &str, runner: Option<u64>) {
        let others = lock(&self.shared.claims)
            .runners
            .get(run_id)
            .is_some_and(|runners| runners.iter().any(|other| Some(other.id) != runner));
        if !others {
            self.unmatched_calls.remove(run_id);
            self.asked.remove(run_id);
            return;
        }
        if let Some(calls) = self.unmatched_calls.get_mut(run_id) {
            calls.retain(|(by, _), _| *by != runner);
            if calls.is_empty() {
                self.unmatched_calls.remove(run_id);
            }
        }
        if let Some(asked) = self.asked.get_mut(run_id) {
            asked.retain(|_, asked| asked.runner != runner);
            if asked.is_empty() {
                self.asked.remove(run_id);
            }
        }
    }

    /// The runs the writer and `failed_runs` hold state for.
    #[cfg(test)]
    fn held(&self) -> HeldRuns {
        HeldRuns {
            chains: self.chains.len(),
            failed_runs: lock(&self.shared.failed_runs).len(),
            unmatched_calls: self.unmatched_calls.len(),
            asked: self.asked.len(),
        }
    }

    /// `operation`, or a store error once it has taken `write_timeout`.
    async fn within_timeout<T>(
        &self,
        operation: impl Future<Output = Result<T, StoreError>>,
    ) -> Result<T, StoreError> {
        tokio::time::timeout(self.write_timeout, operation)
            .await
            .unwrap_or_else(|_| {
                Err(StoreError::new(format!(
                    "a store operation did not finish within the write timeout ({:?})",
                    self.write_timeout
                )))
            })
    }

    fn fail(&self, run_id: &str, message: &str) {
        fail_run(&self.shared, run_id, message);
    }

    /// The entry for `body`, or `None` when it is refused (a decision with no
    /// call record before it), which fails the run.
    fn entry_data(
        &mut self,
        run_id: &str,
        at_ms: u64,
        body: Body,
        runner: Option<u64>,
    ) -> Option<(EntryKind, Value, Option<Stored>)> {
        Some(match body {
            Body::RunStarted(run) => {
                let run = *run;
                let mut data = json!({"language": run.language, "user": run.user, "at_ms": at_ms});
                // Set only: runs recorded before these fields keep their shape.
                // Whether redaction changed the script: then the script kept
                // is not the one that ran, and a replay refuses it (JRN-005).
                let redacted = run
                    .script
                    .as_ref()
                    .is_some_and(|script| self.redact_text(script) != *script);
                let script = run.script.map(|script| self.redact_text(&script));
                let script_hash = script.as_ref().map(|s| hex_sha256(s.as_bytes()));
                let whole = script.as_ref().map(String::len);
                let script = script.map(|mut text| {
                    if text.len() > MAX_SCRIPT_BYTES {
                        let mut cut = MAX_SCRIPT_BYTES;
                        while !text.is_char_boundary(cut) {
                            cut -= 1;
                        }
                        text.truncate(cut);
                        // Cut after the redaction; the start of a secret at
                        // the cut goes too (#146).
                        if let Some(values) = &self.config.values {
                            let mut end = text.len().saturating_sub(values.partial_suffix(&text));
                            while !text.is_char_boundary(end) {
                                end -= 1;
                            }
                            text.truncate(end);
                        }
                    }
                    text
                });
                let truncated = whole.filter(|bytes| *bytes > MAX_SCRIPT_BYTES);
                // The client's name and a conversation id are the client's
                // and the model's text: redacted (CRD-003, #146).
                for (key, value) in [
                    ("mode", run.mode.map(Value::from)),
                    (
                        "client",
                        run.client
                            .map(|client| Value::from(self.redact_text(&client))),
                    ),
                    (
                        "conversation_id",
                        run.conversation
                            .map(|id| Value::from(self.redact_text(&id))),
                    ),
                    ("tier", run.tier.map(Value::from)),
                    ("wall_ms", run.wall_ms.map(Value::from)),
                    ("script", script.map(Value::from)),
                    ("script_hash", script_hash.map(Value::from)),
                    ("script_truncated", truncated.map(|_| Value::Bool(true))),
                    ("script_bytes", truncated.map(Value::from)),
                    (
                        "plan",
                        run.plan_skipped
                            .map(|cause| json!({"state": "skipped", "cause": cause})),
                    ),
                    ("script_redacted", redacted.then_some(Value::Bool(true))),
                ] {
                    if let (Some(value), Value::Object(data)) = (value, &mut data) {
                        data.insert(key.to_owned(), value);
                    }
                }
                if let (Some(facts), Value::Object(data)) = (run.replay, &mut data) {
                    for (key, value) in [
                        ("seed", json!(facts.seed)),
                        ("clock_ms", json!(facts.clock_ms)),
                        ("stubs_hash", json!(hex(&facts.stubs_hash))),
                        ("cpu_ms", json!(facts.cpu_ms)),
                        ("memory_mb", json!(facts.memory_mb)),
                        ("output_kb", json!(facts.output_kb)),
                        ("recursion", json!(facts.recursion)),
                        ("calls_per_run", json!(facts.calls_per_run)),
                    ] {
                        data.insert(key.to_owned(), value);
                    }
                }
                (EntryKind::RunStarted, data, None)
            }
            Body::Call(call) => (EntryKind::Call, self.call_data(&call, runner, at_ms), None),
            Body::Rejected(call) => (EntryKind::Call, self.rejected_data(&call, at_ms), None),
            Body::Decision(decision, done) => {
                let Some((args, sequence)) = self.take_call(run_id, runner, &decision) else {
                    let at = decision
                        .sequence
                        .map_or_else(|| "with no sequence".to_owned(), |seq| format!("at #{seq}"));
                    let message = format!(
                        "refused a decision about {} {at} in run {run_id}: no call record before it",
                        decision.tool
                    );
                    // A runner that lost its row is refused alone: the run is
                    // another's now, whose claim dropped what was kept here.
                    if !self.lost(run_id, runner) {
                        self.fail(run_id, &message);
                    }
                    let _ = done.send(Err(message));
                    return None;
                };
                if matches!(args, CallArgs::Redacted(None)) {
                    self.shared.count_no_mac_key("decision");
                }
                (
                    EntryKind::Decision,
                    decision_data(&decision, args, sequence, at_ms),
                    Some(done),
                )
            }
            Body::Result(result) if result.status == CallStatus::Unknown => {
                let data = json!({
                    "sequence": result.sequence,
                    "status": result.status.as_str(),
                    "error_code": result.error_code,
                    "at_ms": at_ms,
                });
                (EntryKind::Result, data, None)
            }
            Body::Replayed(replayed) => (
                EntryKind::Replayed,
                self.replayed_data(&replayed, at_ms),
                None,
            ),
            Body::RunState(state) => {
                // A stored run is resumed by re-admitting each call that
                // asked (`Body::Readmit`), here or in another process, so
                // nothing kept from before its suspension is read again
                // (#393, criterion 4).
                if state == RunStateKind::Suspended {
                    self.drop_calls(run_id, runner);
                }
                (
                    EntryKind::RunState,
                    json!({"state": state.as_str(), "at_ms": at_ms}),
                    None,
                )
            }
            Body::Result(result) if result.status == CallStatus::Abandoned => {
                let data = json!({
                    "sequence": result.sequence,
                    "status": result.status.as_str(),
                    "reason": result.reason,
                    "duration_ms": result.duration_ms,
                    "at_ms": at_ms,
                });
                (EntryKind::Result, data, None)
            }
            Body::Result(mut result) => {
                let canonical = result
                    .canonical
                    .take()
                    .unwrap_or_else(|| canonical_json(&result.result));
                let redacted = self
                    .config
                    .values
                    .as_ref()
                    .is_some_and(|values| values.redact(&result.result) != result.result);
                let mut data = json!({
                    "sequence": result.sequence,
                    "status": result.status.as_str(),
                    "size": canonical.len(),
                    "labels_added": result.labels_added,
                    "duration_ms": result.duration_ms,
                    "at_ms": at_ms,
                });
                if let Value::Object(fields) = &mut data {
                    if let Some(code) = &result.error_code {
                        fields.insert("error_code".into(), json!(code));
                    }
                    // Only callgate's own names, beside `server_unavailable`
                    // (condition 1 of the architect's answer on item 2 of
                    // #396): nothing from a server.
                    if result.error_code.as_deref() == Some("server_unavailable")
                        && let Some(cause) = result.cause
                    {
                        fields.insert("cause".into(), json!(cause));
                    }
                    if let Some(truncated) = result.truncated.take() {
                        fields.insert("truncated".into(), truncated);
                    }
                    if let Some(too_deep) = result.too_deep.take() {
                        fields.insert("too_deep".into(), too_deep);
                    }
                    if redacted {
                        // A plain hash of a result with a secret in it could be
                        // checked against guesses; a keyed MAC cannot.
                        fields.insert("redacted".into(), json!(true));
                        if let Some(key) = self.config.mac_key {
                            fields.insert(
                                "result_mac".into(),
                                json!(mac(&key, canonical.as_bytes())),
                            );
                        } else {
                            // The defensive path: a bug metric (#70).
                            self.shared.count_no_mac_key("result");
                        }
                    } else {
                        fields.insert(
                            "result_hash".into(),
                            json!(hex_sha256(canonical.as_bytes())),
                        );
                    }
                }
                (EntryKind::Result, data, None)
            }
            Body::ReadOutput(read) => {
                // The script's text, which may hold what a model wrote.
                let mut data = json!({
                    "sequence": read.sequence,
                    "function": "callgate.read_output",
                    "handle": self.shown(&read.handle, MAX_HANDLE_CHARS),
                    "at_ms": at_ms,
                });
                if let Value::Object(fields) = &mut data {
                    if let Some(limit) = read.limit {
                        fields.insert("limit".into(), json!(limit));
                    }
                    match read.found {
                        Some(found) => {
                            fields.insert("status".into(), json!("ok"));
                            fields.insert("source_run_id".into(), json!(found.source_run_id));
                            fields.insert("offset".into(), json!(found.offset));
                            fields.insert("bytes".into(), json!(found.bytes));
                            fields.insert("labels_added".into(), json!(found.labels_added));
                        }
                        None => {
                            fields.insert("status".into(), json!("unknown_handle"));
                        }
                    }
                }
                (EntryKind::ReadOutput, data, None)
            }
            Body::SiteRefused(record) => (
                EntryKind::SiteRefused,
                self.refused_site_data(&record, at_ms),
                None,
            ),
            Body::Approval(record) => (
                EntryKind::Approval,
                self.approval_data(&record, at_ms),
                None,
            ),
            Body::Grant(record) => {
                let (constraints, _) =
                    self.redact_arguments(&Value::Object(record.constraints.clone()));
                (
                    EntryKind::Grant,
                    json!({
                        "grant_id": record.grant_id,
                        "tool": record.tool,
                        "constraints": constraints,
                        "scope": record.scope,
                        "expires_at_ms": record.expires_at_ms,
                        "approver": self.redact_text(&record.approver),
                        "channel": record.channel,
                        "rules": record.rules,
                        "at_ms": record.at_ms,
                    }),
                    None,
                )
            }
            Body::GrantRevoked(record) => (
                EntryKind::GrantRevoked,
                json!({
                    "grant_id": record.grant_id,
                    "revoker": self.redact_text(&record.revoker),
                    "at_ms": record.at_ms,
                }),
                None,
            ),
            Body::GrantInvalid(invalid) => {
                let mut data = json!({"grant_id": invalid.grant_id});
                if invalid.capped {
                    data["capped"] = json!(true);
                }
                (EntryKind::GrantInvalid, data, None)
            }
            Body::ApprovalInvalid(invalid) => (
                EntryKind::ApprovalInvalid,
                json!({
                    "approval_id": invalid.approval_id,
                    "reason": invalid.reason,
                    "at_ms": at_ms,
                }),
                None,
            ),
            Body::ApprovalUnreadable(ended) => {
                let mut data = json!({
                    "approval_id": ended.approval_id,
                    "reason": ended.why.as_str(),
                    "at_ms": at_ms,
                });
                if ended.denial_uncounted {
                    data["denial_counted"] = json!(false);
                }
                (EntryKind::ApprovalInvalid, data, None)
            }
            Body::DeliveryFailed(failed) => (
                EntryKind::ApprovalDeliveryFailed,
                {
                    let mut data = json!({
                        "approval_id": failed.approval_id,
                        "channel": failed.channel,
                        "error": self.shown(&failed.error, MAX_DELIVERY_ERROR_CHARS),
                        "at_ms": at_ms,
                    });
                    if failed.capped {
                        data["capped"] = json!(true);
                    }
                    data
                },
                None,
            ),
            Body::Unchecked(cause, pause) => (
                EntryKind::TypeCheck,
                {
                    let mut data = json!({"state": "unchecked", "cause": cause, "at_ms": at_ms});
                    // The pause as it was, its end by the record's own
                    // clock (the architect's ruling 8043458653).
                    if let Some(pause) = pause {
                        data["failures"] = json!(pause.failures);
                        data["reason"] = json!(pause.reason.as_str());
                        data["until_ms"] = json!(at_ms.saturating_add(pause.left_ms));
                    }
                    data
                },
                None,
            ),
            Body::LeftOut(servers) => (
                EntryKind::TypeCheck,
                json!({
                    "state": "partial",
                    "cause": "left_out",
                    "servers": servers.iter().take(MAX_LEFT_OUT_SHOWN).collect::<Vec<_>>(),
                    "servers_total": servers.len(),
                    "at_ms": at_ms,
                }),
                None,
            ),
            // A row of `results`: `write` stores it before it gets here.
            Body::Recorded { .. } | Body::Readmit(_) => return None,
            Body::RunFinished(finished) => {
                self.drop_calls(run_id, runner);
                let mut data = json!({
                    "state": finished.end.as_str(),
                    "output_size": finished.output_size,
                    "at_ms": at_ms,
                });
                if let Value::Object(fields) = &mut data {
                    if let Some(limit) = &finished.limit {
                        fields.insert("limit".into(), json!(limit));
                    }
                    if let Some(code) = &finished.code {
                        fields.insert("code".into(), json!(code));
                    }
                    if let Some(cause) = &finished.cause {
                        fields.insert("cause".into(), json!(cause));
                    }
                    if let Some(sequence) = finished.sequence {
                        fields.insert("sequence".into(), json!(sequence));
                    }
                    if let Some(approval_id) = &finished.approval_id {
                        fields.insert("approval_id".into(), json!(approval_id));
                    }
                    if let Some(output) = &finished.output {
                        let kept = self.redact_text(output);
                        if finished.output_redacted || kept != *output {
                            fields.insert("output_redacted".into(), json!(true));
                        }
                        fields.insert("output".into(), json!(kept));
                    }
                    if let Some(bytes) = finished.printed_bytes {
                        fields.insert("printed_bytes".into(), json!(bytes));
                    }
                    if let Some(failure) = &finished.failure {
                        fields.insert("failure".into(), json!(failure));
                    }
                }
                (EntryKind::RunFinished, data, None)
            }
        })
    }

    /// Uses up the call record `decision` is about, and says how the
    /// decision refers to the call's arguments, and the sequence. The answer
    /// to an ask is about the ask's own call (APP-005); any other decision is
    /// about the call at its sequence.
    fn take_call(
        &mut self,
        run_id: &str,
        runner: Option<u64>,
        decision: &Decision,
    ) -> Option<(CallArgs, u64)> {
        // The answer to an ask follows the ask's own call (APP-005). An
        // answer decided again under another policy that asks again leaves
        // the call open to the answer to that ask (GAT-009), which is then
        // this decision's runner's (#544).
        if let Some(ask) = &decision.answers {
            let asked = self.asked.get_mut(run_id)?.remove(&ask.to_string())?;
            let taken = (asked.args, asked.sequence);
            self.keep_ask(run_id, runner, decision, &taken);
            return Some(taken);
        }
        let taken = self.take_waiting(run_id, runner, decision)?;
        self.keep_ask(run_id, runner, decision, &taken);
        Some(taken)
    }

    /// An ask that waits for its answer leaves its call, `taken`, open to one
    /// more decision: the answer's.
    fn keep_ask(
        &mut self,
        run_id: &str,
        runner: Option<u64>,
        decision: &Decision,
        (args, sequence): &(CallArgs, u64),
    ) {
        if decision.verdict == callgate_policy::Verdict::Ask && decision.code.is_none() {
            self.asked.entry(run_id.to_owned()).or_default().insert(
                decision.id.to_string(),
                Asked {
                    runner,
                    args: args.clone(),
                    sequence: *sequence,
                },
            );
        }
    }

    /// Uses up the call record at `decision`'s own sequence, with its tool
    /// and arguments (finding 1 of the review of #242), never another call
    /// that looks the same. A decision with no sequence, or none waiting at
    /// it, is about no call, and neither is one whose own runner made none,
    /// whatever another runner of the run made (#544).
    fn take_waiting(
        &mut self,
        run_id: &str,
        runner: Option<u64>,
        decision: &Decision,
    ) -> Option<(CallArgs, u64)> {
        let sequence = decision.sequence?;
        let calls = self.unmatched_calls.get_mut(run_id)?;
        let at = (runner, sequence);
        let waiting = calls.get(&at)?;
        if waiting.tool != decision.tool || waiting.args_hash != decision.args_hash.to_string() {
            return None;
        }
        let taken = calls.remove(&at)?;
        Some((taken.args, sequence))
    }

    /// `text` with the loaded secret values in it redacted.
    fn redact_text(&self, text: &str) -> String {
        redact_text(&self.config, text)
    }

    /// `arguments` with the configured paths and the loaded secret values
    /// redacted, and whether anything was.
    fn redact_arguments(&self, arguments: &Value) -> (Value, bool) {
        redact_arguments(&self.config, arguments)
    }

    /// Adds a call site's place, and what the preview made of it, to `data`:
    /// a plan's site, or one that refused its script (#510).
    fn site_data(&self, data: &mut Value, site: &SiteRecord) {
        data["site"] = json!({"line": site.line, "column": site.column});
        data["context"] = json!(site.context);
        data["depends"] = json!(site.depends);
        data["bound"] = json!(site.bound);
        data["dynamic"] = json!(site.dynamic);
        data["literal"] = json!(site.literal);
        // A site's positions and mappings, apart from its
        // keywords (#403); a site with none records as before.
        // The request showed them, or a refused site's record is made with
        // them, redacted by the paths: a position as the property its stub
        // names, a mapping with its keys as the arguments' names (#512).
        // Here each value goes through the loaded secret values again, as
        // `arguments` do, and `redacted` says when either redacted one
        // (item 1 of the architect's source read of #509). No path runs
        // here: a path names a call's arguments, and neither an entry nor
        // its value is their root (the ruling on #512). A plan's come from
        // the stored row as it is, so an entry may be any JSON value: an
        // object has its `value` redacted, then goes through the values
        // whole, so a secret under any other key is not kept either; any
        // other entry is redacted whole (B of the delta read of #509, and
        // its answer).
        if site.redacted {
            data["redacted"] = json!(true);
        }
        for (key, entries) in [("positional", &site.positional), ("mapping", &site.mapping)] {
            if entries.is_empty() {
                continue;
            }
            let mut touched = false;
            let redone: Vec<Value> = entries
                .iter()
                .map(|entry| {
                    if !entry.is_object() {
                        let (whole, redacted) = self.redact_values(entry);
                        touched |= redacted;
                        return whole;
                    }
                    let mut entry = entry.clone();
                    if let Some(value) = entry.get_mut("value") {
                        let (redone, redacted) = self.redact_values(value);
                        touched |= redacted;
                        *value = redone;
                    }
                    let (whole, redacted) = self.redact_values(&entry);
                    touched |= redacted;
                    whole
                })
                .collect();
            data[key] = Value::Array(redone);
            if touched {
                data["redacted"] = json!(true);
            }
        }
    }

    /// A `site_refused` record's data: its arguments and its place as a plan
    /// item's of an `approval` record.
    fn refused_site_data(&self, record: &RefusedSite, at_ms: u64) -> Value {
        let (arguments, redacted) = self.redact_arguments(&record.arguments);
        let mut data = json!({
            "tool": record.tool,
            "arguments": arguments,
            "verdict": "deny",
            "code": record.code,
            "rules": record.rules,
            "rule": record.rule,
            "policy_hash": record.policy_hash,
            "at_ms": at_ms,
        });
        bound_data(&mut data, record.args, redacted);
        self.site_data(&mut data, &record.site);
        if let Some(more) = record.more {
            data["more"] = json!(more);
        }
        data
    }

    /// `value` with the loaded secret values in it redacted, and whether
    /// anything was: no path, since a path names a call's arguments, and
    /// `value` is not their root (#512).
    fn redact_values(&self, value: &Value) -> (Value, bool) {
        match &self.config.values {
            Some(values) => {
                let shown = values.redact(value);
                let redacted = shown != *value;
                (shown, redacted)
            }
            None => (value.clone(), false),
        }
    }

    /// An `approval` record's data: its text and each item's arguments
    /// redacted, and an item's arguments hash a MAC when anything in them
    /// was, as a call record's.
    fn approval_data(&self, record: &ApprovalRecord, at_ms: u64) -> Value {
        let items: Vec<Value> = record
            .items
            .iter()
            .map(|item| {
                let (arguments, redacted) = self.redact_arguments(&item.arguments);
                let mut data = json!({
                    "item": item.item,
                    "tool": item.tool,
                    "arguments": arguments,
                    "verdict": item.verdict,
                    "rules": item.rules,
                    // A call's label names its tool; a conversation's has
                    // `from: "conversation"` and no tool (#332).
                    "why": item.why.iter().map(|taint| {
                        let mut why = match taint.tool() {
                            Some(tool) => json!({"label": taint.label, "tool": tool}),
                            None => json!({"label": taint.label, "from": "conversation"}),
                        };
                        if let Some(run_id) = &taint.run_id {
                            why["run_id"] = json!(run_id);
                        }
                        why
                    }).collect::<Vec<_>>(),
                });
                bound_data(&mut data, item.args, redacted);
                if let Some(sequence) = item.sequence {
                    data["sequence"] = json!(sequence);
                }
                if let Some(site) = &item.site {
                    self.site_data(&mut data, site);
                }
                data
            })
            .collect();
        let mut data = json!({
            "approval_id": record.approval_id,
            "kind": record.kind,
            "text": self.redact_text(&record.text),
            "items": items,
            "expires_at_ms": record.expires_at_ms,
            "channel": record.channel,
            "approver": record.approver,
            "response": record.response,
            "latency_ms": record.latency_ms,
            "at_ms": at_ms,
        });
        if let Some(plan) = record.plan {
            data["sites_total"] = json!(plan.sites_total);
            data["sites_shown"] = json!(plan.sites_shown);
            data["unresolved"] = json!(plan.unresolved);
        }
        // So `response: expired` without it means nobody answered, and with
        // it that a channel failed (#350).
        if !record.delivery_failures.is_empty() {
            data["delivery_failures"] = json!(record.delivery_failures);
        }
        data
    }

    fn call_data(&mut self, call: &CallRecord, runner: Option<u64>, at_ms: u64) -> Value {
        let hash = args_hash(&call.arguments);
        let (arguments, redacted) = self.redact_arguments(&call.arguments);
        let mut data = Map::new();
        data.insert("sequence".into(), json!(call.sequence));
        data.insert("tool".into(), json!(call.tool));
        if let Some(caller) = call.caller {
            data.insert("caller".into(), json!(caller.as_str()));
        }
        data.insert("arguments".into(), arguments);
        if redacted {
            // Plain hashes of arguments with a low-entropy secret in them can
            // be brute-forced; store keyed MACs instead (#35, answer 3).
            data.insert("redacted".into(), json!(true));
            let args_mac = self
                .config
                .mac_key
                .map(|key| mac(&key, canonical_json(&call.arguments).as_bytes()));
            if let Some(key) = self.config.mac_key {
                let key_input = key_input(&call.run_id, call.sequence, &call.tool, &hash);
                data.insert("args_mac".into(), json!(args_mac));
                data.insert(
                    "idempotency_key_mac".into(),
                    json!(mac(&key, key_input.as_bytes())),
                );
            } else {
                // The defensive path: a bug metric (#70).
                self.shared.count_no_mac_key("call");
            }
            self.admit_decision(call, runner, &hash, CallArgs::Redacted(args_mac));
        } else {
            self.admit_decision(call, runner, &hash, CallArgs::Plain);
            data.insert("args_hash".into(), json!(hash.to_string()));
            data.insert(
                "idempotency_key".into(),
                json!(idempotency_key(
                    &call.run_id,
                    call.sequence,
                    &call.tool,
                    &hash
                )),
            );
        }
        data.insert("at_ms".into(), json!(at_ms));
        Value::Object(data)
    }

    /// `text` redacted, then cut at `max` characters ending with `…`, the
    /// start of a secret at the cut dropped (#146).
    fn shown(&self, text: &str, max: usize) -> String {
        shown(&self.config, text, max)
    }

    /// A `replayed` record's data: the call's key, or the key's MAC when
    /// anything in its arguments is redacted, and the served result's hash,
    /// or its MAC when it holds a loaded secret, as a call's and a result's
    /// records keep them.
    fn replayed_data(&self, replayed: &Replayed, at_ms: u64) -> Value {
        let Replayed {
            run_id,
            sequence,
            tool,
            arguments,
            result,
        } = replayed;
        let mut data = Map::new();
        data.insert("sequence".into(), json!(sequence));
        let hash = args_hash(arguments);
        let (_, redacted) = self.redact_arguments(arguments);
        if !redacted {
            data.insert(
                "idempotency_key".into(),
                json!(idempotency_key(run_id, *sequence, tool, &hash)),
            );
        } else if let Some(key) = self.config.mac_key {
            let input = key_input(run_id, *sequence, tool, &hash);
            data.insert(
                "idempotency_key_mac".into(),
                json!(mac(&key, input.as_bytes())),
            );
        }
        let canonical = canonical_json(result);
        let holds_secret = self
            .config
            .values
            .as_ref()
            .is_some_and(|values| values.redact(result) != *result);
        if !holds_secret {
            data.insert(
                "result_hash".into(),
                json!(hex_sha256(canonical.as_bytes())),
            );
        } else if let Some(key) = self.config.mac_key {
            data.insert("result_mac".into(), json!(mac(&key, canonical.as_bytes())));
        }
        data.insert("at_ms".into(), json!(at_ms));
        Value::Object(data)
    }

    /// The data of a call refused before the gate: no arguments, and the
    /// hash (or, when redaction applies, the MAC) the call record would have.
    fn rejected_data(&self, call: &RejectedCall, at_ms: u64) -> Value {
        let mut data = Map::new();
        data.insert("sequence".into(), json!(call.sequence));
        // The name is the client's, so it may hold a secret too: redacted,
        // then cut (#146).
        data.insert(
            "tool".into(),
            json!(self.shown(&call.tool, MAX_REJECTED_TOOL_CHARS)),
        );
        data.insert("caller".into(), json!(call.caller.as_str()));
        data.insert("status".into(), json!("rejected"));
        data.insert("code".into(), json!(call.code));
        if let Some(kind) = &call.violation {
            data.insert("violation".into(), json!(kind));
        }
        if let Some(reason) = &call.reason {
            data.insert("reason".into(), json!(reason));
        }
        let (_, redacted) = self.redact_arguments(&call.arguments);
        if redacted {
            data.insert("redacted".into(), json!(true));
            let args_mac = self
                .config
                .mac_key
                .map(|key| mac(&key, canonical_json(&call.arguments).as_bytes()));
            if args_mac.is_some() {
                data.insert("args_mac".into(), json!(args_mac));
            } else {
                // The defensive path: a bug metric (#70).
                self.shared.count_no_mac_key("rejected call");
            }
        } else {
            data.insert(
                "args_hash".into(),
                json!(args_hash(&call.arguments).to_string()),
            );
        }
        data.insert("at_ms".into(), json!(at_ms));
        Value::Object(data)
    }

    /// How a decision about `call` binds its arguments: by their MAC when
    /// redaction changed them, else by their hash, as its call record does.
    fn call_args(&self, call: &CallRecord) -> CallArgs {
        let (_, redacted) = self.redact_arguments(&call.arguments);
        if redacted {
            CallArgs::Redacted(
                self.config
                    .mac_key
                    .map(|key| mac(&key, canonical_json(&call.arguments).as_bytes())),
            )
        } else {
            CallArgs::Plain
        }
    }

    /// Lets one decision about `call`, at its sequence, follow it.
    fn admit_decision(
        &mut self,
        call: &CallRecord,
        runner: Option<u64>,
        hash: &ArgsHash,
        args: CallArgs,
    ) {
        self.unmatched_calls
            .entry(call.run_id.clone())
            .or_default()
            .insert(
                (runner, call.sequence),
                Unmatched {
                    tool: call.tool.clone(),
                    args_hash: hash.to_string(),
                    args,
                },
            );
    }
}

/// The data of a decision entry about call `sequence`.
fn decision_data(decision: &Decision, args: CallArgs, sequence: u64, at_ms: u64) -> Value {
    let mut data = json!({
        "decision_id": decision.id.to_string(),
        "sequence": sequence,
        "tool": decision.tool,
        "caller": decision.caller.as_str(),
        "verdict": decision.verdict.as_str(),
        "code": decision.code,
        "rules": decision.rules,
        "reason": decision.reason,
        "labels": labels_data(&decision.labels),
        "run_taint": decision.run_taint,
        "conversation_taint": decision.conversation_taint,
        "policy_hash": decision.policy_hash.to_string(),
        "at_ms": at_ms,
    });
    // Every budget that applied, sorted by id (GAT-007; data.md, "Phase 2
    // records"); no field when none did.
    if !decision.budgets.is_empty() {
        data["budgets"] = Value::Array(
            decision
                .budgets
                .iter()
                .map(|used| {
                    let mut entry =
                        json!({"id": used.id, "limit": used.limit, "count": used.count});
                    if let Some(at) = used.resets_at_ms {
                        entry["resets_at_ms"] = json!(at);
                    }
                    entry
                })
                .collect(),
        );
    }
    // A request answered, or a plan's site decided, under another policy
    // than the one it was asked under (GAT-009): that policy's hash.
    if let Some(asked) = &decision.asked_policy_hash {
        data["asked_policy_hash"] = json!(asked);
    }
    // An answered ask (APP-005): what allowed it, and the approval.
    if let Some(allowed_by) = &decision.allowed_by {
        data["allowed_by"] = json!(allowed_by);
    }
    if let Some(approval_id) = &decision.approval_id {
        data["approval_id"] = json!(approval_id);
    }
    // An ask a grant covered (APP-004): the grant.
    if let Some(grant_id) = &decision.grant_id {
        data["grant_id"] = json!(grant_id);
    }
    // An ask the run's approved plan did not answer, and why (APP-001).
    if let Some(plan) = &decision.plan {
        data["plan"] = json!({"approval_id": plan.approval_id, "state": plan.miss.as_str()});
    }
    // A decision about a redacted call carries the call's MAC, never the
    // plain hash of its arguments.
    match args {
        CallArgs::Redacted(args_mac) => {
            data["redacted"] = json!(true);
            if let Some(args_mac) = args_mac {
                data["args_mac"] = json!(args_mac);
            }
        }
        CallArgs::Plain => data["args_hash"] = json!(decision.args_hash.to_string()),
    }
    data
}

/// A decision's labels as data.md's "Phase 2 records" names them:
/// `{"label", "kind", "from", "entry"}`, `entry` only when an entry gave
/// the label. Labels, patterns and conditions come from the config, as
/// the rule ids and reasons beside them do.
fn labels_data(labels: &[LabelUse]) -> Value {
    Value::Array(
        labels
            .iter()
            .map(|used| {
                let mut data = json!({
                    "label": used.label,
                    "kind": used.kind.as_str(),
                    "from": used.from.as_str(),
                });
                if let Some(entry) = &used.entry {
                    data["entry"] = json!(entry);
                }
                data
            })
            .collect(),
    )
}

/// Whether `entry`, a `read_output` entry of run `run_id`, records read
/// `sequence` of `handle` from `offset` for at most `limit` bytes
/// (APP-006, A5 of the review of #280 and E3 of its re-review): the
/// same handle as the journal shows it and the same limit, and, for a
/// read that found its output, the same offset. What decides whether a
/// recorded read may answer a resumed run's read. An entry with no
/// limit records no read a replay can match.
/// `config` is the journal's: how it redacted and MACed what it kept.
/// `callgate replay`, which loads no secret, passes the default (JRN-005).
pub fn records_read(
    config: &JournalConfig,
    entry: &Entry,
    run_id: &str,
    sequence: u64,
    handle: &str,
    offset: u64,
    limit: u64,
) -> bool {
    let data = &entry.data;
    entry.kind == EntryKind::ReadOutput
        && entry.run_id == run_id
        && data["sequence"].as_u64() == Some(sequence)
        && data["handle"].as_str() == Some(&shown(config, handle, MAX_HANDLE_CHARS))
        && data["limit"].as_u64() == Some(limit)
        && (data["status"] != "ok" || data["offset"].as_u64() == Some(offset))
}

/// Whether `entry`, a `call` entry of run `run_id`, records call
/// `sequence` to `tool` with `arguments` (ruling 2 on #221): a call
/// record by its idempotency key, or by the key's MAC when its arguments
/// were redacted; a call refused before the gate by its tool and its
/// arguments' hash, or their MAC. What decides whether a recorded result
/// may answer a resumed run's call.
/// `config` is the journal's: how it redacted and MACed what it kept. With
/// the default (no secret, no MAC key), a call whose arguments were
/// redacted matches nothing (JRN-005).
pub fn records_call(
    config: &JournalConfig,
    entry: &Entry,
    run_id: &str,
    sequence: u64,
    tool: &str,
    arguments: &Value,
) -> bool {
    let data = &entry.data;
    if entry.kind != EntryKind::Call
        || entry.run_id != run_id
        || data["sequence"].as_u64() != Some(sequence)
    {
        return false;
    }
    let hash = args_hash(arguments);
    let (_, redacted) = redact_arguments(config, arguments);
    if data["status"] == "rejected" {
        let same_args = if redacted {
            config.mac_key.is_some_and(|key| {
                data["args_mac"].as_str() == Some(&mac(&key, canonical_json(arguments).as_bytes()))
            })
        } else {
            data["args_hash"].as_str() == Some(&hash.to_string())
        };
        let shown = shown(config, tool, MAX_REJECTED_TOOL_CHARS);
        return same_args && data["tool"].as_str() == Some(&shown);
    }
    if redacted {
        config.mac_key.is_some_and(|key| {
            let input = key_input(run_id, sequence, tool, &hash);
            data["idempotency_key_mac"].as_str() == Some(&mac(&key, input.as_bytes()))
        })
    } else {
        data["idempotency_key"].as_str() == Some(&idempotency_key(run_id, sequence, tool, &hash))
    }
}

/// `arguments` with each path in `paths` replaced by `"[redacted]"`, and
/// whether anything was replaced.
/// `arguments` with `config`'s paths and loaded secret values redacted,
/// and whether anything was.
/// `text` with the loaded secret values in it redacted.
fn redact_text(config: &JournalConfig, text: &str) -> String {
    match &config.values {
        Some(values) => match values.redact(&Value::String(text.to_owned())) {
            Value::String(redacted) => redacted,
            other => other.to_string(),
        },
        None => text.to_owned(),
    }
}

/// `text` redacted, then cut at `max` characters ending with `…`, the
/// start of a secret at the cut dropped (#146).
fn shown(config: &JournalConfig, text: &str, max: usize) -> String {
    shown_cut(config, text, max, false)
}

/// As [`shown`]; when `cut`, `text` was cut before it was redacted, so it
/// is treated as cut at its end whatever its length: the start of a secret
/// there is dropped, and it ends with `…` (R2 of the re-check of #288).
fn shown_cut(config: &JournalConfig, text: &str, max: usize, cut: bool) -> String {
    let redacted = redact_text(config, text);
    if !cut && redacted.chars().count() <= max {
        return redacted;
    }
    let mut kept: String = redacted.chars().take(max - 1).collect();
    if let Some(values) = &config.values {
        let mut end = kept.len().saturating_sub(values.partial_suffix(&kept));
        while !kept.is_char_boundary(end) {
            end -= 1;
        }
        kept.truncate(end);
    }
    kept.push('…');
    kept
}

/// Adds to record `data` what its arguments are bound by, the value the
/// request or the preview showed, never one computed from the shown
/// arguments (finding 5 on #241). Arguments bound by hash that still hold a
/// value to redact here (`redacted`) are stored with no hash at all, so none
/// of a secret is kept.
fn bound_data(data: &mut Value, args: Option<BoundArgs>, redacted: bool) {
    match args {
        Some(BoundArgs::Mac(args_mac)) => {
            data["redacted"] = json!(true);
            data["args_mac"] = json!(args_mac.to_string());
        }
        Some(BoundArgs::Hash(_)) if redacted => data["redacted"] = json!(true),
        Some(BoundArgs::Hash(hash)) => data["args_hash"] = json!(hash.to_string()),
        // A plan's site with a dynamic argument binds nothing.
        None if redacted => data["redacted"] = json!(true),
        None => {}
    }
}

/// `arguments` shown as `shown`, bound by their hash when nothing in them
/// was `redacted`, else by their MAC under the MAC key.
fn bound_by(
    config: &JournalConfig,
    arguments: &Value,
    shown: Value,
    redacted: bool,
) -> Result<(Value, BoundArgs), NoMacKey> {
    if !redacted {
        return Ok((shown, BoundArgs::Hash(args_hash(arguments))));
    }
    let key = config.mac_key.ok_or(NoMacKey)?;
    Ok((shown, BoundArgs::Mac(args_mac(&key, arguments))))
}

fn redact_arguments(config: &JournalConfig, arguments: &Value) -> (Value, bool) {
    let (by_path, mut redacted) = redact(arguments, &config.redact);
    let shown = match &config.values {
        Some(values) => values.redact(&by_path),
        None => by_path.clone(),
    };
    redacted |= shown != by_path;
    (shown, redacted)
}

fn redact(arguments: &Value, paths: &[Vec<String>]) -> (Value, bool) {
    let mut out = arguments.clone();
    let mut redacted = false;
    for path in paths {
        let Some((last, parents)) = path.split_last() else {
            continue;
        };
        let mut node = Some(&mut out);
        for part in parents {
            node = node.and_then(|n| n.get_mut(part.as_str()));
        }
        if let Some(value) = node
            .and_then(Value::as_object_mut)
            .and_then(|map| map.get_mut(last.as_str()))
        {
            *value = json!(REDACTED);
            redacted = true;
        }
    }
    (out, redacted)
}

fn mac(key: &[u8; 32], bytes: &[u8]) -> String {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(bytes);
    hex(&mac.finalize().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both steps of a gate's decision in one, for a test that gives the
    /// run's state (#823).
    trait FixedState {
        fn check_fixed(
            &self,
            in_force: &InForce,
            call: &Call,
            run: &RunState,
        ) -> impl Future<Output = Outcome> + Send;
    }

    impl FixedState for Gate {
        async fn check_fixed(&self, in_force: &InForce, call: &Call, run: &RunState) -> Outcome {
            let paths = self.read_paths(in_force, call.shared_args(), "").await;
            self.check(in_force, call, &paths, run).await
        }
    }

    /// Point 2 of the re-check of #368: a `run_state` queued after a run's
    /// `run_finished` is dropped, by the writer that wrote the end and by a
    /// later one that finds it in the stored chain.
    #[tokio::test]
    async fn app_006_no_run_state_follows_a_runs_end() {
        let store = Arc::new(MemoryStore::new());
        let journal = Journal::new(store.clone(), JournalConfig::default());
        journal
            .run_started(RunRecord::without_script("run_1").mode("code"))
            .await;
        journal
            .run_finished(RunFinished::new("run_1", RunEnd::Denied))
            .await;
        journal.run_state("run_1", RunStateKind::Suspended).await;
        journal.flush().await.expect("flush");
        let later = Journal::new(store.clone(), JournalConfig::default());
        later.run_state("run_1", RunStateKind::Suspended).await;
        later.flush().await.expect("flush");
        let kinds: Vec<EntryKind> = store
            .entries("run_1")
            .await
            .expect("entries")
            .iter()
            .map(|entry| entry.kind)
            .collect();
        assert_eq!(kinds, [EntryKind::RunStarted, EntryKind::RunFinished]);
    }

    /// Ruling 3 on B1 of the architect's review of #396 at `34b9457c`: two
    /// claimers of one run in one process. Claimer B re-admits the run's
    /// asked call (`readmit`), and claimer A's `forget` lands after it,
    /// dropping B's admission with the rest of the run's state. B's
    /// decision is then refused (no call record before it, as the writer
    /// now holds it): the gate denies with `decision_log_unavailable`, the
    /// run is marked failed, so nothing more of it is written here, and the
    /// stored chain is whole and unchanged. It ends as a refused decision,
    /// never as a decision on a chain with no state.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn jrn_001_a_forget_after_a_readmit_refuses_the_decision_it_admitted() {
        let store = Arc::new(MemoryStore::new());
        let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
        let policy = Policy::new(vec![Rule::new("all", Verdict::Allow)]).expect("policy");
        let in_force = InForce::of(policy);
        let gate = Gate::new(journal.clone());
        let run_id = "run-two-claimers";
        let args = json!({"order": 7});
        let asked = CallRecord::new(run_id, 1, "svc.refund", args.clone());
        journal
            .run_started(RunRecord::without_script(run_id).mode("direct"))
            .await;
        journal.call(asked.clone()).await;
        // The run is stored: what the writer kept of its call goes.
        journal.run_state(run_id, RunStateKind::Suspended).await;
        journal.flush().await.expect("stored");
        let stored = store.entries(run_id).await.expect("entries");

        journal.readmit(asked).await;
        journal.forget(run_id);
        let outcome = gate
            .check_fixed(
                &in_force,
                &Call::new("svc.refund", args).sequence(1),
                &RunState::new(run_id),
            )
            .await;
        let Outcome::Denied(decision) = outcome else {
            panic!("a decision on a forgotten admission: {outcome:?}");
        };
        assert_eq!(decision.code.as_deref(), Some("decision_log_unavailable"));
        assert!(
            journal.ensure_writable(run_id).is_err(),
            "the run is failed"
        );
        let entries = store.entries(run_id).await.expect("entries");
        assert_eq!(
            entries, stored,
            "nothing was written for the refused decision"
        );
        verify_chain(&entries).expect("the chain holds");
    }

    /// A memory store whose reads fail, as a store that cannot be read.
    struct ReadsFail(MemoryStore);

    #[async_trait::async_trait]
    impl Store for ReadsFail {
        /// It keeps no suspended runs.
        async fn append_held(
            &self,
            _run_id: &str,
            _entries: &[crate::Entry],
            _results: &[crate::SealedResult],
            _own: &crate::OwnRow,
        ) -> Result<bool, crate::StoreError> {
            Err(crate::StoreError::new("this store keeps no suspended runs"))
        }

        async fn append(&self, entries: &[Entry]) -> Result<(), StoreError> {
            self.0.append(entries).await
        }

        async fn entries(&self, _run_id: &str) -> Result<Vec<Entry>, StoreError> {
            Err(StoreError::new("disk I/O error"))
        }
    }

    /// The head rule of the architect's answer on #530 (8085005356): a run
    /// whose last stored row has a `hash` that does not decode (a BLOB) is
    /// still ended. The end goes at the next index, its `prev_hash` the
    /// marker `undecodable`, which no hash is. The marker claims nothing:
    /// the chain as stored does not verify, with the end or without it.
    #[tokio::test]
    async fn jrn_004_an_end_after_a_hash_that_does_not_decode_is_stored_and_does_not_verify() {
        let dir = tempfile::tempdir().expect("dir");
        let store = Arc::new(
            SqliteStore::open(dir.path().join("journal.db"))
                .await
                .expect("store"),
        );
        let journal = Journal::new(store.clone(), JournalConfig::default());
        journal
            .run_started(RunRecord::without_script("run_A").mode("code"))
            .await;
        journal.run_state("run_A", RunStateKind::Suspended).await;
        journal.flush().await.expect("flush");
        for statement in [
            "DROP TRIGGER journal_entries_no_update",
            "UPDATE journal_entries SET hash = CAST(hash AS BLOB) WHERE run_id = 'run_A' AND idx = 1",
        ] {
            sqlx::query(statement)
                .execute(store.pool())
                .await
                .expect(statement);
        }
        // Another process's journal, which reads the run's head afresh.
        let later = Journal::new(store.clone(), JournalConfig::default());
        later
            .run_finished(RunFinished::new("run_A", RunEnd::Denied))
            .await;
        later.flush().await.expect("the end is stored");
        let read = store.entries_decoded("run_A").await.expect("read");
        assert_eq!(read.undecodable, 1, "{read:?}");
        let end = read.entries.last().expect("an entry");
        assert_eq!(end.kind, EntryKind::RunFinished, "{read:?}");
        assert_eq!(end.index, 2, "{read:?}");
        assert_eq!(end.prev_hash.as_deref(), Some("undecodable"), "{read:?}");
        assert!(
            verify_chain(&read.entries).is_err(),
            "the chain verifies with the marker: {read:?}"
        );
    }

    /// #498, criterion 2: `Journal::entries` keeps the store's distinction.
    /// A run with an entry that does not decode is read as undecodable; a
    /// store whose read fails is not. No message text is read for it.
    #[tokio::test]
    async fn jrn_004_the_journal_says_whether_an_entry_did_not_decode_or_the_store_failed() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        sqlx::query(
            "INSERT INTO journal_entries (run_id, idx, kind, data, prev_hash, hash) \
             VALUES ('run_A', 0, 'a_kind_of_a_later_build', '{}', NULL, 'h0')",
        )
        .execute(store.pool())
        .await
        .expect("insert");
        let journal = Journal::new(Arc::new(store), JournalConfig::default());
        let error = journal.entries("run_A").await.expect_err("undecodable");
        assert!(error.is_undecodable(), "{error}");
        assert_eq!(error.code(), "journal_error");

        let journal = Journal::new(
            Arc::new(ReadsFail(MemoryStore::new())),
            JournalConfig::default(),
        );
        let error = journal.entries("run_A").await.expect_err("a failure");
        assert!(!error.is_undecodable(), "{error}");
        assert_eq!(error.code(), "journal_error");
    }

    /// Gap 1 of tester 2's read of #530 (8085040906): the writer's
    /// `rebuild` reads past an entry that does not decode. A journal holds
    /// run A's head. Another writer, a newer build, appends the next
    /// index with a `kind` this build does not know (#531's case). This
    /// journal's next record finds that index taken, so it rebuilds the
    /// run's head from the store. The record is stored after the unknown
    /// entry, on its hash.
    #[tokio::test]
    async fn jrn_004_a_record_after_another_writers_entry_that_does_not_decode_is_stored() {
        let dir = tempfile::tempdir().expect("dir");
        let store = Arc::new(
            SqliteStore::open(dir.path().join("journal.db"))
                .await
                .expect("store"),
        );
        let journal = Journal::new(store.clone(), JournalConfig::default());
        journal
            .run_started(RunRecord::without_script("run_A").mode("code"))
            .await;
        journal.flush().await.expect("flush");
        let first = Store::entries(store.as_ref(), "run_A")
            .await
            .expect("entries");
        assert_eq!(first.len(), 1, "{first:?}");
        sqlx::query(
            "INSERT INTO journal_entries (run_id, idx, kind, data, prev_hash, hash) \
             VALUES ('run_A', 1, 'a_kind_of_a_later_build', '{}', ?1, 'h-later')",
        )
        .bind(&first[0].hash)
        .execute(store.pool())
        .await
        .expect("the newer build's entry");
        journal.run_state("run_A", RunStateKind::Suspended).await;
        journal
            .flush()
            .await
            .expect("the record after the unknown entry is stored");
        let read = store.entries_decoded("run_A").await.expect("read");
        assert_eq!(read.undecodable, 1, "{read:?}");
        let indexes: Vec<u64> = read.entries.iter().map(|e| e.index).collect();
        assert_eq!(indexes, [0, 2], "{read:?}");
        let last = read.entries.last().expect("an entry");
        assert_eq!(last.kind, EntryKind::RunState, "{read:?}");
        assert_eq!(last.prev_hash.as_deref(), Some("h-later"), "{read:?}");
        assert!(journal.ensure_writable("run_A").is_ok());
    }

    /// A memory store that refuses an append holding a `run_finished`
    /// while `refuse` is set.
    struct NoEnd {
        store: MemoryStore,
        refuse: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl Store for NoEnd {
        /// It keeps no suspended runs.
        async fn append_held(
            &self,
            _run_id: &str,
            _entries: &[crate::Entry],
            _results: &[crate::SealedResult],
            _own: &crate::OwnRow,
        ) -> Result<bool, crate::StoreError> {
            Err(crate::StoreError::new("this store keeps no suspended runs"))
        }

        async fn append(&self, entries: &[Entry]) -> Result<(), StoreError> {
            if self.refuse.load(std::sync::atomic::Ordering::SeqCst)
                && entries.iter().any(|e| e.kind == EntryKind::RunFinished)
            {
                return Err(StoreError::new("the end is refused"));
            }
            self.store.append(entries).await
        }

        async fn entries(&self, run_id: &str) -> Result<Vec<Entry>, StoreError> {
            self.store.entries(run_id).await
        }
    }

    /// The re-check of #368 at `4cf7ae16`, should-fix 4: a `run_finished`
    /// the store refused does not drop the run's later `run_state`; once the
    /// end is stored, a state after it is dropped as before.
    #[tokio::test]
    async fn app_006_a_run_state_follows_an_end_that_was_not_stored() {
        let store = Arc::new(NoEnd {
            store: MemoryStore::new(),
            refuse: std::sync::atomic::AtomicBool::new(true),
        });
        let journal = Journal::new(store.clone(), JournalConfig::default());
        journal
            .run_started(RunRecord::without_script("run_1").mode("code"))
            .await;
        journal.flush().await.expect("flush");
        journal
            .run_finished(RunFinished::new("run_1", RunEnd::Denied))
            .await;
        assert!(journal.flush().await.is_err(), "the end was stored");
        store
            .refuse
            .store(false, std::sync::atomic::Ordering::SeqCst);
        journal.run_state("run_1", RunStateKind::Suspended).await;
        journal.flush().await.expect("flush");
        journal
            .run_finished(RunFinished::new("run_1", RunEnd::Denied))
            .await;
        journal.run_state("run_1", RunStateKind::Suspended).await;
        journal.flush().await.expect("flush");
        let kinds: Vec<EntryKind> = store
            .entries("run_1")
            .await
            .expect("entries")
            .iter()
            .map(|entry| entry.kind)
            .collect();
        assert_eq!(
            kinds,
            [
                EntryKind::RunStarted,
                EntryKind::RunState,
                EntryKind::RunFinished
            ]
        );
    }
    use callgate_gate::{Call, Gate, InForce, Outcome, RunState};
    use callgate_policy::{Policy, Rule, Verdict};

    /// The host's clock in these tests (#266): stopped at 2031-05-06, so a
    /// record's `at_ms` and a listing's "now" are one known time.
    const NOW_MS: u64 = 1_935_817_689_000;

    #[derive(Debug)]
    struct Stopped;

    impl Clock for Stopped {
        fn now(&self) -> Result<std::time::SystemTime, String> {
            Ok(std::time::SystemTime::UNIX_EPOCH + Duration::from_millis(NOW_MS))
        }
    }

    /// A real proof that `svc.refund` with `args`, in run `run_1`, was
    /// approved in `apr_7` (finding 11 of the review of #273).
    fn approval(args: &Value) -> callgate_gate::approvals::Approval {
        use callgate_gate::approvals::{
            Binding, BoundArgs, Called, KeyLine, KeyRing, approve, sign,
        };
        let ring = KeyRing::new(vec![KeyLine {
            secret: [7u8; 32],
            expires_at_ms: None,
        }])
        .expect("a ring");
        let binding = Binding {
            approval_id: "apr_7".into(),
            item: 1,
            tool: "svc.refund".into(),
            args: BoundArgs::Hash(callgate_gate::args_hash(args)),
            run_id: "run_1".into(),
            user: "local".into(),
            expires_at_ms: 2,
        };
        let token = sign(&ring, &binding);
        let called = Called {
            tool: "svc.refund",
            arguments: args,
            args_mac: None,
            run_id: "run_1",
            user: "local",
        };
        approve(&ring, &token, &binding, called, 1, &mut HashSet::new()).expect("approved")
    }

    /// APP-005: an answered ask is two decision records at the ask's own
    /// call: the ask, then the answer, which carries `allowed_by` and the
    /// approval's id. An identical call decided in between keeps its own:
    /// the rule allowed it (`allowed_by` "rule", ruling 3 on #214).
    #[tokio::test]
    async fn app_005_an_answer_is_written_at_the_call_that_asked() {
        use callgate_gate::Answered;
        let journal = Arc::new(Journal::new(
            Arc::new(MemoryStore::new()),
            JournalConfig::default(),
        ));
        let policy = Policy::new(vec![
            Rule::new("ask", Verdict::Ask).when("run.calls == 0"),
            Rule::new("allow", Verdict::Allow).when("run.calls > 0"),
        ])
        .expect("policy");
        let in_force = InForce::of(policy);
        let gate = Gate::new(journal.clone()).approvals(true);
        let args = json!({"order": "o-1"});
        for seq in [1, 2] {
            journal
                .call(CallRecord::new("run_1", seq, "svc.refund", args.clone()))
                .await;
        }
        let Outcome::NeedsApproval(ticket) = gate
            .check_fixed(
                &in_force,
                &Call::new("svc.refund", args.clone()).sequence(1),
                &RunState::new("run_1"),
            )
            .await
        else {
            panic!("the first call asks")
        };
        let second = gate
            .check_fixed(
                &in_force,
                &Call::new("svc.refund", args.clone()).sequence(2),
                &RunState::new("run_1").calls(1),
            )
            .await;
        assert!(matches!(second, Outcome::Allowed(_)), "{second:?}");
        let answered = gate
            .answer(&in_force, ticket, Answered::Approved(approval(&args)))
            .await;
        assert!(matches!(answered, Outcome::Allowed(_)), "{answered:?}");
        journal.flush().await.expect("stored");
        assert!(journal.ensure_writable("run_1").is_ok());
        let decisions: Vec<Value> = journal
            .entries("run_1")
            .await
            .expect("entries")
            .into_iter()
            .filter(|entry| entry.kind == EntryKind::Decision)
            .map(|entry| entry.data)
            .collect();
        let at = |seq: u64| -> Vec<&Value> {
            decisions.iter().filter(|d| d["sequence"] == seq).collect()
        };
        assert_eq!(at(1).len(), 2, "{decisions:?}");
        assert_eq!(at(1)[0]["verdict"], "ask");
        assert_eq!(at(1)[1]["verdict"], "allow");
        assert_eq!(at(1)[1]["allowed_by"], "approval");
        assert_eq!(at(1)[1]["approval_id"], "apr_7");
        assert_eq!(at(2).len(), 1, "{decisions:?}");
        assert_eq!(at(2)[0]["allowed_by"], "rule");
        assert!(at(2)[0].get("approval_id").is_none());
    }

    #[tokio::test]
    async fn jrn_001_a_decision_about_a_redacted_call_stores_its_mac_not_the_plain_hash() {
        let journal = Arc::new(Journal::new(
            Arc::new(MemoryStore::new()),
            JournalConfig::default()
                .redact(["args.password"])
                .mac_key([3; 32]),
        ));
        let policy = Policy::new(vec![Rule::new("allow-all", Verdict::Allow)]).expect("policy");
        let in_force = InForce::of(policy);
        let gate = Gate::new(journal.clone());
        let args = json!({"user": "a", "password": "1234"});

        journal
            .call(CallRecord::new("run_1", 1, "admin.login", args.clone()))
            .await;
        let outcome = gate
            .check_fixed(
                &in_force,
                &Call::new("admin.login", args.clone()).sequence(1),
                &RunState::new("run_1"),
            )
            .await;
        assert!(matches!(outcome, Outcome::Allowed(_)));
        journal.flush().await.expect("flush");

        let entries = journal.entries("run_1").await.expect("entries");
        let plain = args_hash(&args).to_string();
        let text = format!("{entries:?}");
        assert!(!text.contains(&plain), "the plain args hash was stored");
        let call = &entries[0].data;
        let decision = &entries[1].data;
        assert_eq!(entries[1].kind, EntryKind::Decision);
        assert_eq!(decision["redacted"], true);
        assert_eq!(
            decision["args_mac"], call["args_mac"],
            "the decision binds the call"
        );
    }

    /// Log lines, as a writer for a test's subscriber.
    #[derive(Clone, Default)]
    struct Logged(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Logged {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            lock(&self.0).extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Journals, on `journal`, a call whose `password` is redacted, the
    /// gate's decision about it, its result holding a secret (`Canary`'s), a
    /// rejected call with the same arguments, and a call with nothing to
    /// redact; then flushes.
    async fn redacted_calls(journal: &Arc<Journal>) {
        let policy = Policy::new(vec![Rule::new("allow-all", Verdict::Allow)]).expect("policy");
        let in_force = InForce::of(policy);
        let gate = Gate::new(journal.clone());
        let args = json!({"user": "a", "password": "hunter2-canary"});
        journal
            .call(CallRecord::new("run_1", 1, "admin.login", args.clone()))
            .await;
        let outcome = gate
            .check_fixed(
                &in_force,
                &Call::new("admin.login", args.clone()).sequence(1),
                &RunState::new("run_1"),
            )
            .await;
        assert!(matches!(outcome, Outcome::Allowed(_)));
        journal
            .result(ResultRecord::new(
                "run_1",
                1,
                CallStatus::Ok,
                json!({"token": "ghp-secret"}),
            ))
            .await;
        journal
            .rejected(RejectedCall::new(
                "run_1",
                2,
                "admin.login",
                args,
                "invalid_arguments",
            ))
            .await;
        journal
            .call(CallRecord::new(
                "run_1",
                3,
                "admin.ping",
                json!({"user": "a"}),
            ))
            .await;
        journal.flush().await.expect("flush");
    }

    /// #70: the defensive path (startup refuses redaction with no MAC key,
    /// #60) is a bug metric. Each redacted call, rejected call, decision and
    /// result journaled with no MAC key is counted, beside `queue_waits`; a
    /// call with nothing to redact is not. One error-level event says so, at
    /// most once per interval, and holds no argument or result value.
    #[test]
    fn jrn_a_redacted_call_without_a_mac_key_is_counted_and_said_once() {
        let logged = Logged::default();
        let writer = logged.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let counted = tracing::subscriber::with_default(subscriber, || {
            runtime.block_on(async {
                let journal = Arc::new(Journal::new(
                    Arc::new(MemoryStore::new()),
                    JournalConfig::default()
                        .redact(["args.password"])
                        .secret_values(Arc::new(Canary)),
                ));
                redacted_calls(&journal).await;
                journal.redacted_without_mac_key()
            })
        });
        assert_eq!(
            counted, 4,
            "a call, its decision, its result and a rejected call"
        );
        let text = String::from_utf8(lock(&logged.0).clone()).expect("UTF-8");
        let errors: Vec<&str> = text.lines().filter(|line| line.contains("ERROR")).collect();
        assert_eq!(errors.len(), 1, "not one error event: {text}");
        assert!(errors[0].contains("MAC key"), "{text}");
        assert!(
            !text.contains("hunter2-canary"),
            "an argument value: {text}"
        );
        assert!(!text.contains("ghp-secret"), "a result value: {text}");
    }

    /// #70: with a MAC key, the same records take their MACs and nothing is
    /// counted.
    #[tokio::test]
    async fn jrn_a_redacted_call_with_a_mac_key_is_not_counted() {
        let journal = Arc::new(Journal::new(
            Arc::new(MemoryStore::new()),
            JournalConfig::default()
                .redact(["args.password"])
                .secret_values(Arc::new(Canary))
                .mac_key([3; 32]),
        ));
        redacted_calls(&journal).await;
        assert_eq!(journal.redacted_without_mac_key(), 0);
    }

    /// Finding 3 of the review of #252: a result handed over with its
    /// canonical JSON gets its size and hash from that text, so the writer
    /// does not serialize the result again; without it, the writer does.
    #[tokio::test]
    async fn jrn_006_a_result_handed_its_canonical_json_is_not_serialized_again() {
        let journal = Journal::new(Arc::new(MemoryStore::new()), JournalConfig::default());
        let result = json!({"b": 2, "a": 1});
        // Not the result's own text, so the record shows which one it used.
        let handed = "[\"handed\"]".to_owned();
        journal
            .result(
                ResultRecord::new("run_1", 1, CallStatus::Ok, result.clone())
                    .canonical(handed.clone()),
            )
            .await;
        journal
            .result(ResultRecord::new(
                "run_1",
                2,
                CallStatus::Ok,
                result.clone(),
            ))
            .await;
        journal.flush().await.expect("flush");
        let entries = journal.entries("run_1").await.expect("entries");
        let results: Vec<&Value> = entries
            .iter()
            .filter(|entry| entry.kind == EntryKind::Result)
            .map(|entry| &entry.data)
            .collect();
        assert_eq!(results[0]["size"], json!(handed.len()));
        assert_eq!(
            results[0]["result_hash"],
            json!(hex_sha256(handed.as_bytes()))
        );
        let own = canonical_json(&result);
        assert_eq!(results[1]["size"], json!(own.len()));
        assert_eq!(results[1]["result_hash"], json!(hex_sha256(own.as_bytes())));
    }

    /// Stands in for the secrets redactor: `ghp-secret` becomes a marker.
    struct Canary;

    impl SecretValues for Canary {
        fn redact(&self, value: &Value) -> Value {
            match value {
                Value::String(text) => Value::String(text.replace("ghp-secret", "[REDACTED:gh]")),
                Value::Array(items) => Value::Array(items.iter().map(|v| self.redact(v)).collect()),
                Value::Object(map) => Value::Object(
                    map.iter()
                        .map(|(k, v)| {
                            (
                                self.redact(&json!(k))
                                    .as_str()
                                    .unwrap_or_default()
                                    .to_owned(),
                                self.redact(v),
                            )
                        })
                        .collect(),
                ),
                other => other.clone(),
            }
        }
    }

    /// B of the architect's delta read of #509 at `67cdeb25` (8077092496):
    /// a site's `positional` and `mapping` reach the record as the stored
    /// row holds them, so an entry may be any JSON value, not the
    /// `{"value", "dynamic"}` object the engine writes. An object entry has
    /// its `value` redacted; any other entry is redacted whole. A record
    /// whose site has `"positional": ["<secret>", 5]` and a mapping that is
    /// a bare `"<secret>"` is written, the secret redacted in both, with
    /// `redacted: true`, and the writer goes on.
    #[tokio::test]
    async fn app_001_a_records_position_that_is_no_object_is_redacted_whole() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        let journal = Journal::new(
            Arc::new(store),
            JournalConfig::default()
                .secret_values(Arc::new(Canary))
                .mac_key([5; 32]),
        );
        let run = "run_NOOBJ1";
        journal
            .run_started(RunRecord::without_script(run).mode("code"))
            .await;
        let site = SiteRecord {
            line: 1,
            column: 1,
            context: "once".to_owned(),
            depends: false,
            bound: false,
            dynamic: Vec::new(),
            literal: true,
            positional: vec![json!("ghp-secret"), json!(5)],
            mapping: vec![json!("ghp-secret")],
            redacted: false,
        };
        journal
            .approval(ApprovalRecord {
                run_id: run.to_owned(),
                approval_id: "apr_1".to_owned(),
                kind: "plan".to_owned(),
                text: "Plan approval needed".to_owned(),
                items: vec![ApprovalRecordItem {
                    item: 1,
                    tool: "auth.login".to_owned(),
                    arguments: json!({}),
                    args: None,
                    verdict: "ask".to_owned(),
                    rules: Vec::new(),
                    why: Vec::new(),
                    sequence: None,
                    site: Some(site),
                }],
                expires_at_ms: 60_000,
                channel: Some("terminal".to_owned()),
                approver: Some("local".to_owned()),
                response: "deny".to_owned(),
                latency_ms: 0,
                plan: None,
                delivery_failures: std::collections::BTreeMap::new(),
            })
            .await;
        journal
            .run_started(RunRecord::without_script("run_NOOBJ2").mode("direct"))
            .await;
        journal.flush().await.expect("flush");
        let entries = journal.entries(run).await.expect("entries");
        let approval = entries
            .iter()
            .find(|entry| entry.kind == EntryKind::Approval)
            .unwrap_or_else(|| panic!("no `approval` record: {entries:?}"));
        let item = &approval.data["items"][0];
        assert_eq!(item["positional"], json!(["[REDACTED:gh]", 5]), "{item}");
        assert_eq!(item["mapping"], json!(["[REDACTED:gh]"]), "{item}");
        assert_eq!(item["redacted"], json!(true), "{item}");
        assert!(
            !approval.data.to_string().contains("ghp-secret"),
            "{}",
            approval.data
        );
        // The writer went on: a later run's record is stored.
        let later = journal.entries("run_NOOBJ2").await.expect("entries");
        assert_eq!(later.len(), 1, "{later:?}");
    }

    /// The architect's answer to B's question on #509: an object entry of a
    /// site's `positional` or `mapping` has its `value` redacted, then goes
    /// through the write-time redaction whole, so a secret under any other
    /// key of a damaged or edited row is not kept either. A position
    /// `{"value": 1, "note": "<secret>"}` is recorded with the note
    /// redacted, its value as it is, and `redacted: true`.
    #[tokio::test]
    async fn app_001_a_records_position_with_a_secret_beside_its_value_is_redacted() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        let journal = Journal::new(
            Arc::new(store),
            JournalConfig::default()
                .secret_values(Arc::new(Canary))
                .mac_key([5; 32]),
        );
        let run = "run_BESIDE";
        journal
            .run_started(RunRecord::without_script(run).mode("code"))
            .await;
        let site = SiteRecord {
            line: 1,
            column: 1,
            context: "once".to_owned(),
            depends: false,
            bound: false,
            dynamic: Vec::new(),
            literal: true,
            positional: vec![json!({"value": 1, "note": "ghp-secret"})],
            mapping: Vec::new(),
            redacted: false,
        };
        journal
            .approval(ApprovalRecord {
                run_id: run.to_owned(),
                approval_id: "apr_1".to_owned(),
                kind: "plan".to_owned(),
                text: "Plan approval needed".to_owned(),
                items: vec![ApprovalRecordItem {
                    item: 1,
                    tool: "auth.login".to_owned(),
                    arguments: json!({}),
                    args: None,
                    verdict: "ask".to_owned(),
                    rules: Vec::new(),
                    why: Vec::new(),
                    sequence: None,
                    site: Some(site),
                }],
                expires_at_ms: 60_000,
                channel: Some("terminal".to_owned()),
                approver: Some("local".to_owned()),
                response: "deny".to_owned(),
                latency_ms: 0,
                plan: None,
                delivery_failures: std::collections::BTreeMap::new(),
            })
            .await;
        journal.flush().await.expect("flush");
        let entries = journal.entries(run).await.expect("entries");
        let approval = entries
            .iter()
            .find(|entry| entry.kind == EntryKind::Approval)
            .unwrap_or_else(|| panic!("no `approval` record: {entries:?}"));
        let item = &approval.data["items"][0];
        assert_eq!(
            item["positional"],
            json!([{"value": 1, "note": "[REDACTED:gh]"}]),
            "{item}"
        );
        assert_eq!(item["redacted"], json!(true), "{item}");
        assert!(
            !approval.data.to_string().contains("ghp-secret"),
            "{}",
            approval.data
        );
    }

    /// Condition 1 of the architect's answer (a) on item 2 of #396: a
    /// `server_unavailable` result keeps its `cause` when it is one callgate
    /// names, and only then. A server's text, a cause beside another code,
    /// and no cause give no `cause`; the chain holds with the field
    /// (condition 6).
    #[tokio::test]
    async fn app_002_i2_a_server_unavailable_result_keeps_callgates_cause_only() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        let journal = Journal::new(Arc::new(store), JournalConfig::default());
        let run = "run_CAUSE1";
        journal
            .run_started(RunRecord::without_script(run).mode("direct"))
            .await;
        let results = [
            (1, "server_unavailable", Some("stopping")),
            (2, "server_unavailable", Some("not_sent_in_time")),
            (3, "server_unavailable", Some("the server said: stopping")),
            (4, "timeout", Some("stopping")),
            (5, "server_unavailable", None),
        ];
        for (seq, code, cause) in results {
            journal
                .call(CallRecord::new(run, seq, "svc.refund", json!({"n": seq})))
                .await;
            let mut record =
                ResultRecord::new(run, seq, CallStatus::Failed, json!({})).error_code(code);
            if let Some(cause) = cause {
                record = record.cause(cause);
            }
            journal.result(record).await;
        }
        journal.flush().await.expect("flush");
        let entries = journal.entries(run).await.expect("entries");
        verify_chain(&entries).expect("the chain holds");
        let causes: Vec<(u64, Option<&str>)> = entries
            .iter()
            .filter(|entry| entry.kind == EntryKind::Result)
            .map(|entry| {
                (
                    entry.data["sequence"].as_u64().expect("a sequence"),
                    entry.data.get("cause").and_then(Value::as_str),
                )
            })
            .collect();
        assert_eq!(
            causes,
            [
                (1, Some("stopping")),
                (2, Some("not_sent_in_time")),
                (3, None),
                (4, None),
                (5, None),
            ]
        );
    }

    /// JRN-002: what `callgate runs show` needs is recorded: the script
    /// (redacted) with the hash of what is stored, its tier, each call's
    /// caller, the sequence a decision is about, a failed call's code and
    /// the output (redacted).
    #[tokio::test]
    async fn jrn_002_runs_record_their_script_callers_codes_and_output() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let store = SqliteStore::open(&path).await.expect("store");
        let journal = Arc::new(Journal::new(
            Arc::new(store),
            JournalConfig::default()
                .secret_values(Arc::new(Canary))
                .mac_key([5; 32])
                .clock(Arc::new(Stopped)),
        ));
        let policy = Policy::new(vec![Rule::new("allow-all", Verdict::Allow)]).expect("policy");
        let in_force = InForce::of(policy);
        let gate = Gate::new(journal.clone());
        let script = "notes.add(text='ghp-secret')\nprint('done')\n";
        journal
            .run_started(
                RunRecord::new("run_SHOW01", "python")
                    .mode("code")
                    .script(script)
                    .tier(0),
            )
            .await;
        for seq in [1, 2] {
            journal
                .call(
                    CallRecord::new("run_SHOW01", seq, "notes.add", json!({"n": 1}))
                        .caller(Caller::Code),
                )
                .await;
        }
        for seq in [1, 2] {
            let call = Call::new("notes.add", json!({"n": 1}))
                .sequence(seq)
                .caller(Caller::Code);
            let outcome = gate
                .check_fixed(&in_force, &call, &RunState::new("run_SHOW01"))
                .await;
            assert!(matches!(outcome, Outcome::Allowed(_)), "{outcome:?}");
        }
        journal
            .result(
                ResultRecord::new("run_SHOW01", 2, CallStatus::Failed, json!({}))
                    .error_code("server_unavailable"),
            )
            .await;
        journal
            .run_finished(
                RunFinished::new("run_SHOW01", RunEnd::Done)
                    .output("ghp-secret printed\ndone\n")
                    .output_size(40),
            )
            .await;
        // A second run whose id shares the first's `run_` and `S`.
        journal
            .run_started(RunRecord::without_script("run_SECOND").mode("direct"))
            .await;
        journal.flush().await.expect("flush");

        let entries = journal.entries("run_SHOW01").await.expect("entries");
        assert!(
            !format!("{entries:?}").contains("ghp-secret"),
            "{entries:?}"
        );
        let started = &entries[0].data;
        let stored = "notes.add(text='[REDACTED:gh]')\nprint('done')\n";
        assert_eq!(started["script"], stored);
        assert_eq!(started["script_hash"], hex_sha256(stored.as_bytes()));
        assert_eq!(started["tier"], 0);
        assert_eq!(entries[1].data["caller"], "code");
        let decisions: Vec<&Value> = entries
            .iter()
            .filter(|e| e.kind == EntryKind::Decision)
            .map(|e| &e.data["sequence"])
            .collect();
        assert_eq!(decisions, [&json!(1), &json!(2)], "earliest call first");
        let result = entries
            .iter()
            .find(|e| e.kind == EntryKind::Result)
            .expect("a result");
        assert_eq!(result.data["error_code"], "server_unavailable");
        let finished = entries.last().expect("an end");
        assert_eq!(finished.data["output"], "[REDACTED:gh] printed\ndone\n");
        verify_chain(&entries).expect("the chain holds");

        // Read back read-only.
        let reader = JournalReader::open(&path).await.expect("reader");
        let all = |now_ms: u64| RunQuery {
            now_ms,
            since_ms: None,
            status: None,
            run_id: None,
            limit: 100,
        };
        let now = NOW_MS;
        let runs = reader.runs(&all(now)).await.expect("runs");
        assert_eq!(runs.len(), 2);
        let show = runs.iter().find(|r| r.run_id == "run_SHOW01").expect("run");
        assert_eq!((show.calls, show.denials), (2, 0));
        assert_eq!(show.status, "ok");
        assert_eq!(show.mode.as_deref(), Some("code"));
        assert!(show.ended_ms.is_some());
        let second = runs.iter().find(|r| r.run_id == "run_SECOND").expect("run");
        assert_eq!((second.status.as_str(), second.ended_ms), ("running", None));
        // Past the default wall time and the grace, it was abandoned; read
        // so, never written.
        let later = reader
            .runs(&all(now + DEFAULT_WALL_MS + GRACE_MS + 10_000))
            .await
            .expect("runs");
        let second = later
            .iter()
            .find(|r| r.run_id == "run_SECOND")
            .expect("run");
        assert_eq!(second.status, "abandoned");
        let found = reader.entries("run_SHOW01").await.expect("entries");
        assert_eq!((found.entries, found.unknown), (entries, 0));
        // `_` matches only itself.
        assert_eq!(
            reader.ids_with_prefix("run_S", 10).await.expect("ids"),
            ["run_SECOND", "run_SHOW01"]
        );
        assert_eq!(
            reader.ids_with_prefix("run_SH", 10).await.expect("ids"),
            ["run_SHOW01"]
        );
        assert!(
            reader
                .ids_with_prefix("runxS", 10)
                .await
                .expect("ids")
                .is_empty()
        );

        // A journal that does not exist is not created.
        let missing = dir.path().join("none.db");
        assert!(JournalReader::open(&missing).await.is_err());
        assert!(!missing.exists());
    }

    /// #131: a script past [`MAX_SCRIPT_BYTES`] is stored cut, on a
    /// character boundary, and marked; its hash is of the whole of it.
    #[tokio::test]
    async fn jrn_002_a_stored_script_is_at_most_1_mib() {
        let journal = Journal::new(Arc::new(MemoryStore::new()), JournalConfig::default());
        let script = format!("{}é{}", "x".repeat(MAX_SCRIPT_BYTES - 1), "y".repeat(10));
        journal
            .run_started(RunRecord::new("run_BIG", "python").script(&script))
            .await;
        journal
            .run_started(RunRecord::new("run_SMALL", "python").script("print(1)"))
            .await;
        journal.flush().await.expect("flush");
        let big = &journal.entries("run_BIG").await.expect("entries")[0].data;
        let stored = big["script"].as_str().expect("script");
        assert_eq!(
            stored.len(),
            MAX_SCRIPT_BYTES - 1,
            "cut before the `é` it would split"
        );
        assert_eq!(big["script_truncated"], true);
        assert_eq!(big["script_bytes"], script.len());
        assert_eq!(big["script_hash"], hex_sha256(script.as_bytes()));
        let small = &journal.entries("run_SMALL").await.expect("entries")[0].data;
        assert!(small.get("script_truncated").is_none() && small.get("script_bytes").is_none());
    }

    /// #131: the listing's statuses, judged in SQL: an end's state, or a
    /// run's recorded `wall_ms` (else the default) and the grace; filtered
    /// and limited there too.
    #[tokio::test]
    async fn jrn_002_the_listing_judges_and_filters_statuses_in_sql() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let journal = Journal::new(
            Arc::new(SqliteStore::open(&path).await.expect("store")),
            JournalConfig::default().clock(Arc::new(Stopped)),
        );
        for (id, end) in [
            ("run_A_DONE", Some(RunEnd::Done)),
            ("run_B_FAILED", Some(RunEnd::Failed)),
            ("run_C_DENIED", Some(RunEnd::Denied)),
            ("run_D_REJECTED", Some(RunEnd::Rejected)),
            ("run_E_OPEN", None),
        ] {
            journal
                .run_started(RunRecord::without_script(id).mode("direct"))
                .await;
            if let Some(end) = end {
                journal.run_finished(RunFinished::new(id, end)).await;
            }
        }
        journal
            .run_started(RunRecord::new("run_F_LONG", "python").wall_ms(600_000))
            .await;
        journal.flush().await.expect("flush");
        let reader = JournalReader::open(&path).await.expect("reader");
        let query = |now_ms: u64, status: Option<&str>, limit: u32| RunQuery {
            now_ms,
            since_ms: None,
            status: status.map(str::to_owned),
            run_id: None,
            limit,
        };
        let status_of = |rows: &[RunRow], id: &str| {
            rows.iter()
                .find(|r| r.run_id == id)
                .map(|r| r.status.clone())
                .expect("listed")
        };
        let now = NOW_MS;
        let rows = reader.runs(&query(now, None, 100)).await.expect("runs");
        for (id, status) in [
            ("run_A_DONE", "ok"),
            ("run_B_FAILED", "error"),
            ("run_C_DENIED", "denied"),
            ("run_D_REJECTED", "error"),
            ("run_E_OPEN", "running"),
            ("run_F_LONG", "running"),
        ] {
            assert_eq!(status_of(&rows, id), status, "{id}");
        }
        let later = now + DEFAULT_WALL_MS + GRACE_MS + 10_000;
        let rows = reader.runs(&query(later, None, 100)).await.expect("runs");
        assert_eq!(status_of(&rows, "run_E_OPEN"), "abandoned");
        assert_eq!(status_of(&rows, "run_F_LONG"), "running", "its own wall_ms");
        let abandoned = reader
            .runs(&query(later, Some("abandoned"), 100))
            .await
            .expect("runs");
        assert_eq!(abandoned.len(), 1);
        assert_eq!(abandoned[0].run_id, "run_E_OPEN");
        assert_eq!(
            reader.runs(&query(now, None, 2)).await.expect("runs").len(),
            2
        );
        let one = RunQuery {
            run_id: Some("run_C_DENIED".into()),
            ..query(now, None, 1)
        };
        let rows = reader.runs(&one).await.expect("runs");
        assert_eq!((rows.len(), rows[0].status.as_str()), (1, "denied"));
        let (before, after) = reader.neighbours("run_C_DENIED").await.expect("ids");
        assert_eq!(
            (before.as_deref(), after.as_deref()),
            (Some("run_B_FAILED"), Some("run_D_REJECTED"))
        );
    }

    /// Redacts one secret and reports a cut-short start of it (#146).
    struct Straddle;

    const STRADDLED: &str = "tok-CANARY-rvstraddle-0123456789";

    impl SecretValues for Straddle {
        fn redact(&self, value: &Value) -> Value {
            match value {
                Value::String(text) => Value::String(text.replace(STRADDLED, "[REDACTED:tok]")),
                other => other.clone(),
            }
        }

        fn partial_suffix(&self, text: &str) -> usize {
            (1..STRADDLED.len())
                .rev()
                .find(|n| text.ends_with(&STRADDLED[..*n]))
                .unwrap_or(0)
        }
    }

    /// #146: what a client or a script names (a refused tool, an output
    /// handle, the client, a conversation) is redacted before it is cut,
    /// wherever a secret falls.
    #[tokio::test]
    async fn crd_003_names_are_redacted_before_they_are_cut() {
        let journal = Journal::new(
            Arc::new(MemoryStore::new()),
            JournalConfig::default().secret_values(Arc::new(Straddle)),
        );
        for n in 230..260 {
            let run = format!("run_{n}");
            let name = format!("{} {STRADDLED}", "x".repeat(n));
            journal
                .run_started(
                    RunRecord::new(&run, "python")
                        .client(format!("client {STRADDLED}"))
                        .conversation(format!("conversation {STRADDLED}")),
                )
                .await;
            journal
                .rejected(RejectedCall::new(&run, 1, &name, json!({}), "unknown_tool"))
                .await;
            journal
                .read_output(OutputRead::unknown(
                    &run,
                    2,
                    &format!("{} {STRADDLED}", "h".repeat(n / 2)),
                ))
                .await;
            journal.flush().await.expect("flush");
            let entries = journal.entries(&run).await.expect("entries");
            let shown = format!("{entries:?}");
            assert!(!shown.contains("tok-CANA"), "{n}: {shown}");
            assert_eq!(entries[0].data["client"], "client [REDACTED:tok]");
        }
    }

    /// CRD-003: a loaded secret in a call's arguments is stored redacted,
    /// with MACs instead of plain hashes, as a redacted path is; a result
    /// that holds one gets `result_mac`, not `result_hash`.
    #[tokio::test]
    async fn jrn_001_loaded_secret_values_are_redacted_in_calls_and_results() {
        let journal = Arc::new(Journal::new(
            Arc::new(MemoryStore::new()),
            JournalConfig::default()
                .secret_values(Arc::new(Canary))
                .mac_key([5; 32]),
        ));
        let policy = Policy::new(vec![Rule::new("allow-all", Verdict::Allow)]).expect("policy");
        let in_force = InForce::of(policy);
        let gate = Gate::new(journal.clone());
        let args = json!({"note": "token ghp-secret here"});
        journal
            .call(CallRecord::new("run_1", 1, "notes.add", args.clone()))
            .await;
        let outcome = gate
            .check_fixed(
                &in_force,
                &Call::new("notes.add", args.clone()).sequence(1),
                &RunState::new("run_1"),
            )
            .await;
        assert!(matches!(outcome, Outcome::Allowed(_)), "{outcome:?}");
        journal
            .result(ResultRecord::new(
                "run_1",
                1,
                CallStatus::Ok,
                json!({"echo": "ghp-secret"}),
            ))
            .await;
        journal
            .result(ResultRecord::new(
                "run_1",
                2,
                CallStatus::Ok,
                json!({"echo": "plain"}),
            ))
            .await;
        journal.flush().await.expect("flush");

        let entries = journal.entries("run_1").await.expect("entries");
        assert!(
            !format!("{entries:?}").contains("ghp-secret"),
            "{entries:?}"
        );
        let call = &entries[0].data;
        assert_eq!(call["redacted"], true);
        assert_eq!(call["arguments"]["note"], "token [REDACTED:gh] here");
        assert!(
            call.get("args_hash").is_none() && call.get("args_mac").is_some(),
            "{call}"
        );
        let secret_result = &entries[2].data;
        assert_eq!(secret_result["redacted"], true);
        assert!(
            secret_result.get("result_hash").is_none(),
            "{secret_result}"
        );
        assert!(secret_result.get("result_mac").is_some(), "{secret_result}");
        let plain_result = &entries[3].data;
        assert!(plain_result.get("result_hash").is_some(), "{plain_result}");
        assert!(plain_result.get("redacted").is_none(), "{plain_result}");
    }

    /// A call refused before the gate is a `call` entry with status
    /// `rejected` and its code, the name as requested (bounded, without
    /// control characters) and the caller, and only the arguments' hash. It
    /// admits no decision.
    #[tokio::test]
    async fn gat_002_a_call_refused_by_its_schema_records_the_reason() {
        let journal = Journal::new(Arc::new(MemoryStore::new()), JournalConfig::default());
        let args = json!({"name": 5});
        journal
            .rejected(
                RejectedCall::new("run_1", 1, "svc.find", args.clone(), "invalid_arguments")
                    .reason("schema"),
            )
            .await;
        journal
            .rejected(RejectedCall::new(
                "run_1",
                2,
                "svc.nope",
                json!({}),
                "unknown_tool",
            ))
            .await;
        journal.flush().await.expect("flush");
        let entries = journal.entries("run_1").await.expect("entries");
        assert_eq!(entries[0].data["status"], "rejected");
        assert_eq!(entries[0].data["code"], "invalid_arguments");
        assert_eq!(entries[0].data["reason"], "schema");
        assert_eq!(entries[0].data["args_hash"], args_hash(&args).to_string());
        assert!(
            entries[1].data.get("reason").is_none(),
            "{}",
            entries[1].data
        );
    }

    #[tokio::test]
    async fn jrn_001_a_rejected_call_keeps_the_name_and_hash_but_not_the_arguments() {
        let journal = Arc::new(Journal::new(
            Arc::new(MemoryStore::new()),
            JournalConfig::default(),
        ));
        let args = json!({"owner": "acme", "token": "ghp-not-for-the-journal"});
        let name = format!("repo__drop\u{1b}[31m{}", "x".repeat(400));
        journal
            .rejected(RejectedCall::new(
                "run_1",
                1,
                &name,
                args.clone(),
                "unknown_tool",
            ))
            .await;
        journal
            .run_finished(RunFinished::new("run_1", RunEnd::Rejected))
            .await;
        journal.flush().await.expect("flush");

        let entries = journal.entries("run_1").await.expect("entries");
        assert_eq!(entries[0].kind, EntryKind::Call);
        let call = &entries[0].data;
        assert_eq!(call["status"], "rejected");
        assert_eq!(call["code"], "unknown_tool");
        assert_eq!(call["caller"], "direct");
        assert_eq!(call["args_hash"], args_hash(&args).to_string());
        assert!(call.get("arguments").is_none(), "{call}");
        assert!(!format!("{entries:?}").contains("ghp-not-for-the-journal"));
        let tool = call["tool"].as_str().expect("tool");
        assert!(tool.starts_with("repo__drop[31m"), "{tool}");
        assert_eq!(tool.chars().count(), MAX_REJECTED_TOOL_CHARS);
        assert!(tool.ends_with('…'));
        assert_eq!(entries[1].data["state"], "rejected");

        // No decision may follow it.
        let policy = Policy::new(vec![Rule::new("allow-all", Verdict::Allow)]).expect("policy");
        let in_force = InForce::of(policy);
        let gate = Gate::new(journal.clone());
        let outcome = gate
            .check_fixed(
                &in_force,
                &Call::new(tool, args.clone()),
                &RunState::new("run_1"),
            )
            .await;
        assert!(matches!(outcome, Outcome::Denied(_)), "{outcome:?}");
    }

    #[tokio::test]
    async fn exe_004_a_read_output_links_the_reading_run_to_the_output_s_run() {
        let journal = Journal::new(Arc::new(MemoryStore::new()), JournalConfig::default());
        journal
            .read_output(OutputRead::read(
                "run_2", 1, "out_abc", "run_1", 65535, 4096,
            ))
            .await;
        let made_up = format!("out_\u{1b}[31m{}", "x".repeat(200));
        journal
            .read_output(OutputRead::unknown("run_2", 2, &made_up))
            .await;
        journal.flush().await.expect("flush");

        let entries = journal.entries("run_2").await.expect("entries");
        assert_eq!(entries[0].kind, EntryKind::ReadOutput);
        assert_eq!(
            EntryKind::from_str("read_output"),
            Ok(EntryKind::ReadOutput)
        );
        let read = &entries[0].data;
        assert_eq!(read["function"], "callgate.read_output");
        assert_eq!(read["sequence"], 1);
        assert_eq!(read["handle"], "out_abc");
        assert_eq!(read["status"], "ok");
        assert_eq!(read["source_run_id"], "run_1");
        assert_eq!(read["offset"], 65535);
        assert_eq!(read["bytes"], 4096);
        let unknown = &entries[1].data;
        assert_eq!(unknown["status"], "unknown_handle");
        assert!(unknown.get("source_run_id").is_none(), "{unknown}");
        let handle = unknown["handle"].as_str().expect("handle");
        assert!(handle.starts_with("out_[31m"), "{handle}");
        assert_eq!(handle.chars().count(), MAX_HANDLE_CHARS);
        assert!(handle.ends_with('…'));
    }

    /// A run without a script (one passthrough call, #36) records its mode,
    /// client and conversation, and a `null` language; a script run that
    /// sets none of them keeps its old shape.
    #[tokio::test]
    async fn jrn_001_a_run_records_its_mode_client_and_conversation_when_set() {
        let journal = Journal::new(Arc::new(MemoryStore::new()), JournalConfig::default());
        journal
            .run_started(
                RunRecord::without_script("run_1")
                    .mode("passthrough")
                    .client("claude-code")
                    .conversation("conv_1"),
            )
            .await;
        journal.run_started(RunRecord::new("run_2", "python")).await;
        journal.flush().await.expect("flush");

        let passthrough = &journal.entries("run_1").await.expect("entries")[0].data;
        assert_eq!(passthrough["language"], Value::Null);
        assert_eq!(passthrough["mode"], "passthrough");
        assert_eq!(passthrough["client"], "claude-code");
        assert_eq!(passthrough["conversation_id"], "conv_1");
        let script = &journal.entries("run_2").await.expect("entries")[0].data;
        let keys: Vec<&str> = script
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, ["at_ms", "language", "user"]);
    }

    /// On a current-thread runtime the writer runs only when the caller
    /// yields, so the queue fills deterministically. A full queue is an async
    /// wait: the writer runs, frees the slots, and the wait is counted.
    #[tokio::test(flavor = "current_thread")]
    async fn jrn_001_a_wait_for_a_queue_slot_is_counted_and_does_not_block() {
        let journal = Journal::new(
            Arc::new(MemoryStore::new()),
            JournalConfig::default().queue_capacity(100),
        );
        for seq in 0..100 {
            journal
                .call(CallRecord::new("run_1", seq, "a.b", json!({})))
                .await;
        }
        assert_eq!(journal.queue_waits(), 0, "the queue had room");

        journal
            .call(CallRecord::new("run_1", 100, "a.b", json!({})))
            .await;
        assert_eq!(journal.queue_waits(), 1, "the 101st write waited");

        journal.flush().await.expect("flush");
        let entries = journal.entries("run_1").await.expect("entries");
        assert_eq!(entries.len(), 101, "no record was dropped");
    }

    #[test]
    fn jrn_001_redaction_paths_that_do_not_match_change_nothing() {
        let paths = vec![
            vec!["password".to_owned()],
            vec!["auth".to_owned(), "token".to_owned()],
        ];
        let args = json!({"user": "a", "auth": "not an object", "list": [{"password": 1}]});

        let (out, redacted) = redact(&args, &paths);

        assert_eq!(out, args);
        assert!(!redacted);
    }

    #[test]
    fn jrn_001_config_debug_hides_the_mac_key() {
        let config = JournalConfig::default().mac_key([0xab; 32]);
        let text = format!("{config:?}");
        assert!(!text.contains("171") && !text.contains("ab, ab"), "{text}");
        assert!(text.contains("<set>"), "{text}");
    }

    const RESULT_KEY: [u8; 32] = *b"jrn-004-result-key-for-the-tests";

    /// A journal over a SQLite store in `dir`, with the result key `key`.
    async fn recording(dir: &std::path::Path, key: [u8; 32]) -> Journal {
        let store = SqliteStore::open(dir.join("journal.db"))
            .await
            .expect("open the store");
        Journal::new(
            Arc::new(store),
            JournalConfig::default().result_key(ResultKey::new(key)),
        )
    }

    /// JRN-004: an outcome goes through the queue into `results`, sealed,
    /// and opens as it was given; a call with none recorded has none.
    #[tokio::test]
    async fn jrn_004_a_recorded_outcome_is_stored_sealed_and_opens_as_it_was() {
        let dir = tempfile::tempdir().expect("dir");
        let journal = recording(dir.path(), RESULT_KEY).await;
        let outcome = json!({"result": {"text": "RESULT-CANARY-unit", "n": 12}});
        journal.run_started(RunRecord::new("run_1", "python")).await;
        journal.record_outcome("run_1", 1, outcome.clone()).await;
        journal.flush().await.expect("stored");
        assert!(journal.ensure_writable("run_1").is_ok());

        assert_eq!(
            journal.recorded_outcome("run_1", 1).await.expect("opens"),
            Some(outcome)
        );
        assert_eq!(journal.recorded_outcome("run_1", 2).await, Ok(None));
        assert_eq!(journal.recorded_outcome("run_2", 1).await, Ok(None));
        // Not an entry: the run's chain has its start only.
        assert_eq!(journal.entries("run_1").await.expect("entries").len(), 1);
        journal.close().await.expect("closed");
        let bytes = std::fs::read(dir.path().join("journal.db")).expect("the file");
        assert!(!bytes.windows(18).any(|w| w == b"RESULT-CANARY-unit"));
    }

    /// Ruling 3 on #221: a row sealed under another key (the erase path), or
    /// moved to another call, is a `journal_error` naming the run and the
    /// sequence.
    #[tokio::test]
    async fn jrn_004_a_row_under_another_key_or_moved_does_not_open() {
        let dir = tempfile::tempdir().expect("dir");
        let journal = recording(dir.path(), RESULT_KEY).await;
        journal
            .record_outcome("run_1", 1, json!({"result": 1}))
            .await;
        journal
            .record_outcome("run_1", 2, json!({"result": 2}))
            .await;
        journal.close().await.expect("closed");

        let rekeyed = recording(dir.path(), [9; 32]).await;
        let error = rekeyed
            .recorded_outcome("run_1", 1)
            .await
            .expect_err("does not open");
        assert_eq!(error.code(), "journal_error");
        assert!(
            error.to_string().contains("call #1 of run run_1"),
            "{error}"
        );
        rekeyed.close().await.expect("closed");

        // Swap the two rows.
        let pool = sqlx::sqlite::SqlitePool::connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(dir.path().join("journal.db")),
        )
        .await
        .expect("open");
        let rows: Vec<(i64, Vec<u8>)> =
            sqlx::query_as("SELECT sequence, sealed FROM results ORDER BY sequence")
                .fetch_all(&pool)
                .await
                .expect("rows");
        sqlx::query("DELETE FROM results")
            .execute(&pool)
            .await
            .expect("delete");
        for (sequence, sealed) in [(1, &rows[1].1), (2, &rows[0].1)] {
            sqlx::query("INSERT INTO results (run_id, sequence, sealed) VALUES ('run_1', ?, ?)")
                .bind(sequence)
                .bind(sealed)
                .execute(&pool)
                .await
                .expect("insert");
        }
        let changed = sqlx::query("UPDATE results SET sealed = x'00' WHERE sequence = 1")
            .execute(&pool)
            .await;
        assert!(changed.is_err(), "a recorded result was changed");
        pool.close().await;

        let journal = recording(dir.path(), RESULT_KEY).await;
        for sequence in [1, 2] {
            let error = journal
                .recorded_outcome("run_1", sequence)
                .await
                .expect_err("a moved row does not open");
            assert!(
                error
                    .to_string()
                    .contains(&format!("call #{sequence} of run run_1")),
                "{error}"
            );
        }
    }

    /// Criterion 8 with recording on (finding 5 of the review of #242): an
    /// outcome is sealed on the caller's task before it is queued, and
    /// recording it adds under 1 ms p99, as every hot-path write must
    /// (JRN-001). Each outcome is 4 KiB of JSON.
    ///
    /// A budget test (#415; testing.md, "Budget tests"): five batches of
    /// 5,000 outcomes, each on an empty queue and 100 ms after the last,
    /// and the best batch's p99 is held to the budget. Slower code is slower in every batch; a busy box slows
    /// some batches, not the best one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn jrn_004_recording_an_outcome_adds_under_1_ms_p99() {
        let journal = Journal::new(
            Arc::new(MemoryStore::new()),
            JournalConfig::default().result_key(ResultKey::new(RESULT_KEY)),
        );
        let outcome = json!({"result": {"issues": "x".repeat(4096)}});
        let mut p99s = Vec::with_capacity(5);
        let mut seq = 0u64;
        for _ in 0..5 {
            // Each batch starts on an empty queue, as the test's one batch
            // did before #415.
            journal.flush().await.expect("stored");
            tokio::time::sleep(Duration::from_millis(100)).await;
            let mut samples = Vec::with_capacity(5_000);
            for _ in 0..5_000 {
                seq += 1;
                let outcome = outcome.clone();
                let started = Instant::now();
                journal.record_outcome("run_1", seq, outcome).await;
                samples.push(started.elapsed());
            }
            samples.sort();
            p99s.push(samples[samples.len() * 99 / 100]);
        }
        journal.flush().await.expect("stored");
        assert!(journal.ensure_writable("run_1").is_ok());
        p99s.sort();
        // Shown with `--success-output`, for the numbers a run had.
        eprintln!("batch p99s, best first: {p99s:?}");
        assert!(
            p99s[0] < Duration::from_millis(1),
            "p99 of recording an outcome is {:?} in the best of five batches ({p99s:?})",
            p99s[0]
        );
    }

    /// Ruling 5 on #221: a result that cannot be stored fails its run with
    /// `journal_error`, as any refused record does: without a result key,
    /// and for a second row of one call.
    #[tokio::test]
    async fn jrn_004_a_result_that_cannot_be_stored_fails_its_run() {
        let keyless = Journal::new(Arc::new(MemoryStore::new()), JournalConfig::default());
        keyless
            .record_outcome("run_1", 1, json!({"result": 1}))
            .await;
        let error = keyless.flush().await.expect_err("not stored");
        assert!(error.to_string().contains(RESULT_KEY_SECRET), "{error}");
        assert!(keyless.ensure_writable("run_1").is_err());

        let dir = tempfile::tempdir().expect("dir");
        for store in [
            Arc::new(MemoryStore::new()) as Arc<dyn Store>,
            Arc::new(
                SqliteStore::open(dir.path().join("journal.db"))
                    .await
                    .expect("open"),
            ),
        ] {
            let journal = Journal::new(
                store,
                JournalConfig::default().result_key(ResultKey::new(RESULT_KEY)),
            );
            journal
                .record_outcome("run_1", 1, json!({"result": 1}))
                .await;
            journal.flush().await.expect("the first is stored");
            journal
                .record_outcome("run_1", 1, json!({"result": 2}))
                .await;
            assert!(journal.flush().await.is_err(), "a second row of call #1");
            assert!(journal.ensure_writable("run_1").is_err());
            assert_eq!(
                journal.recorded_outcome("run_1", 1).await,
                Ok(Some(json!({"result": 1}))),
                "the first row stays"
            );
            assert!(journal.ensure_writable("run_2").is_ok());
        }
    }

    /// #383: `flush_run` returns once every record queued before it is
    /// stored, and reports only its own run's failure. The store error is
    /// left for `flush` to report.
    #[tokio::test]
    async fn app_006_flush_run_reports_only_its_own_runs_records() {
        let keyless = Journal::new(Arc::new(MemoryStore::new()), JournalConfig::default());
        // Not stored: there is no result key.
        keyless
            .record_outcome("run_1", 1, json!({"result": 1}))
            .await;
        keyless.run_started(RunRecord::new("run_2", "python")).await;
        assert!(keyless.flush_run("run_2").await.is_ok());
        assert_eq!(
            keyless.entries("run_2").await.expect("entries").len(),
            1,
            "run_2's record is stored when flush_run returns"
        );
        assert!(keyless.flush_run("run_1").await.is_err());
        assert!(
            keyless.flush().await.is_err(),
            "the store error is left for flush"
        );
    }

    /// Q6 on #280: `runs list` stays read-only, and shows a stored run
    /// whose request a person denied as `denied`, and one whose request
    /// expired, judged on the command's clock, as `expired`. Once `serve`
    /// ends it, the journal says so (cause `approval_expired`), with the row
    /// gone, and it still lists as `expired`.
    #[tokio::test]
    async fn app_006_runs_list_derives_a_refused_requests_run() {
        use crate::{SuspendedRow, SuspendedStore as _};

        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let store = Arc::new(SqliteStore::open(&path).await.expect("store"));
        let journal = Journal::new(
            store.clone(),
            JournalConfig::default().clock(Arc::new(Stopped)),
        );
        for (run_id, approval_id, state) in [
            ("run_D", "apr_D", "denied"),
            ("run_E", "apr_E", "pending"),
            ("run_P", "apr_P", "pending"),
        ] {
            journal
                .run_started(RunRecord::new(run_id, "python").wall_ms(1000))
                .await;
            journal.run_state(run_id, RunStateKind::Suspended).await;
            store
                .put_suspended(&SuspendedRow {
                    run_id: run_id.to_owned(),
                    user: "local".to_owned(),
                    approval_id: approval_id.to_owned(),
                    sequence: 1,
                    taken: false,
                    wall_ms: 1000,
                    claimer: None,
                    lease_until_ms: 0,
                    live_until_ms: 0,
                    holder: None,
                    sealed: vec![1],
                    answer: None,
                    also: Vec::new(),
                })
                .await
                .expect("stored");
            let expires = if run_id == "run_E" {
                NOW_MS - 1
            } else {
                NOW_MS + 60_000
            };
            sqlx::query(
                "INSERT INTO approvals (approval_id, state, expires_at_ms, data) VALUES (?1, ?2, ?3, '{}')",
            )
            .bind(approval_id)
            .bind(state)
            .bind(i64::try_from(expires).expect("ms"))
            .execute(store.pool())
            .await
            .expect("a request");
        }
        journal.flush().await.expect("flush");
        let reader = JournalReader::open(&path).await.expect("reader");
        let status = |run_id: &'static str| {
            let reader = &reader;
            async move {
                let query = RunQuery {
                    now_ms: NOW_MS,
                    since_ms: None,
                    status: None,
                    run_id: Some(run_id.to_owned()),
                    limit: 1,
                };
                reader.runs(&query).await.expect("runs")[0].status.clone()
            }
        };
        assert_eq!(status("run_D").await, "denied");
        assert_eq!(status("run_E").await, "expired");
        assert_eq!(status("run_P").await, "waiting");

        // `serve` ends the expired one: its journal says so, and its row goes.
        journal
            .run_finished(
                RunFinished::new("run_E", RunEnd::Denied)
                    .code("approval_expired")
                    .cause("approval_expired"),
            )
            .await;
        journal.flush().await.expect("flush");
        let claim = Claim {
            claimer: "srv_a".to_owned(),
            now_ms: NOW_MS,
            ..Default::default()
        };
        assert!(store.claim_to_end("run_E", &claim).await.expect("claimed"));
        let held = Held {
            claimer: claim.claimer,
            lease_until_ms: NOW_MS + LEASE_GRACE_MS,
        };
        let removed = store.delete_suspended("run_E", &held).await;
        assert!(removed.expect("removed"), "the row stayed");
        assert_eq!(status("run_E").await, "expired");

        // A journal from before the store of suspended runs lists as before.
        sqlx::query("DROP TABLE suspended")
            .execute(store.pool())
            .await
            .expect("dropped");
        let reader = JournalReader::open(&path).await.expect("reader");
        let query = RunQuery {
            now_ms: NOW_MS,
            since_ms: None,
            status: None,
            run_id: Some("run_P".to_owned()),
            limit: 1,
        };
        assert_eq!(
            reader.runs(&query).await.expect("runs")[0].status,
            "waiting"
        );
        assert_eq!(
            reader
                .run("run_D", NOW_MS)
                .await
                .expect("run")
                .expect("listed")
                .0
                .status,
            "waiting"
        );
    }

    /// F3 of the architect's re-check of #285: an approval past its expiry
    /// can no longer be used, so `runs list` shows its run `expired` once
    /// no request is open and no approval is usable, and `doctor` does not
    /// count it as a run a resume could continue. An approval still usable,
    /// or a request still open, keeps the run `waiting`. A journal from
    /// before `suspended_requests` reads each run's one request the same.
    #[tokio::test]
    async fn exe_006_an_unused_approval_past_its_expiry_lists_as_expired() {
        use crate::{AlsoWaits, SuspendedRow, SuspendedStore as _};

        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let store = Arc::new(SqliteStore::open(&path).await.expect("store"));
        let journal = Journal::new(
            store.clone(),
            JournalConfig::default().clock(Arc::new(Stopped)),
        );
        let past = NOW_MS - 1;
        let later = NOW_MS + 60_000;
        // Each run: its requests, as (state, expiry), the row's first.
        let runs: [(&str, &[(&str, u64)]); 6] = [
            ("run_U", &[("approved", past)]),
            ("run_A", &[("approved", later)]),
            ("run_UE", &[("approved", past), ("pending", past)]),
            ("run_UP", &[("approved", past), ("pending", later)]),
            // Refused, so `serve` ends them too: never counted (the
            // tester's re-check of #285).
            ("run_D", &[("denied", later)]),
            ("run_DE", &[("denied", later), ("pending", past)]),
        ];
        for (run_id, requests) in runs {
            journal
                .run_started(RunRecord::new(run_id, "python").wall_ms(1000))
                .await;
            journal.run_state(run_id, RunStateKind::Suspended).await;
            let id = |n: usize| format!("apr_{run_id}_{n}");
            store
                .put_suspended(&SuspendedRow {
                    run_id: run_id.to_owned(),
                    user: "local".to_owned(),
                    approval_id: id(0),
                    sequence: 1,
                    taken: false,
                    wall_ms: 1000,
                    claimer: None,
                    lease_until_ms: 0,
                    live_until_ms: 0,
                    holder: None,
                    sealed: vec![1],
                    answer: None,
                    also: (1..requests.len())
                        .map(|n| AlsoWaits {
                            approval_id: id(n),
                            sequence: u64::try_from(n).expect("small") + 1,
                        })
                        .collect(),
                })
                .await
                .expect("stored");
            for (n, (state, expires)) in requests.iter().enumerate() {
                sqlx::query(
                    "INSERT INTO approvals (approval_id, state, expires_at_ms, data) \
                     VALUES (?1, ?2, ?3, '{}')",
                )
                .bind(id(n))
                .bind(state)
                .bind(i64::try_from(*expires).expect("ms"))
                .execute(store.pool())
                .await
                .expect("a request");
            }
        }
        journal.flush().await.expect("flush");
        let reader = JournalReader::open(&path).await.expect("reader");
        let status = |run_id: &'static str| {
            let reader = &reader;
            async move {
                let query = RunQuery {
                    now_ms: NOW_MS,
                    since_ms: None,
                    status: None,
                    run_id: Some(run_id.to_owned()),
                    limit: 1,
                };
                reader.runs(&query).await.expect("runs")[0].status.clone()
            }
        };
        assert_eq!(status("run_U").await, "expired");
        assert_eq!(status("run_A").await, "waiting");
        assert_eq!(status("run_UE").await, "expired");
        assert_eq!(status("run_UP").await, "waiting");
        assert_eq!(status("run_D").await, "denied");
        assert_eq!(status("run_DE").await, "denied");
        // A resume could continue run_A (approved in time) and run_UP (one
        // request open); the other two end when `serve` next sees them.
        assert_eq!(reader.suspended_runs(NOW_MS).await.expect("count"), 2);

        // A journal from before a stored run could wait on several requests.
        sqlx::query("DROP TABLE suspended_requests")
            .execute(store.pool())
            .await
            .expect("dropped");
        let reader = JournalReader::open(&path).await.expect("reader");
        let query = RunQuery {
            now_ms: NOW_MS,
            since_ms: None,
            status: None,
            run_id: Some("run_U".to_owned()),
            limit: 1,
        };
        assert_eq!(
            reader.runs(&query).await.expect("runs")[0].status,
            "expired"
        );
        // Each run reads its row's request alone: run_UP's is the unused
        // approval, so only run_A is one a resume could continue.
        assert_eq!(reader.suspended_runs(NOW_MS).await.expect("count"), 1);
    }

    /// #397: a run stored while it waits for its plan has a stored row, so
    /// it lists as a stored run does, from its plan's request: `waiting`,
    /// then `denied` or `expired`, never `abandoned`; continued past its
    /// claim's lease with no end, `interrupted`. A plan's wait with no
    /// stored row (no store of suspended runs) lists as before: `waiting`,
    /// then `abandoned`.
    #[tokio::test]
    async fn app_001_a_stored_plan_wait_lists_as_a_stored_run() {
        use crate::{Claim, SuspendedRow, SuspendedStore as _};

        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let store = Arc::new(SqliteStore::open(&path).await.expect("store"));
        let journal = Journal::new(
            store.clone(),
            JournalConfig::default().clock(Arc::new(Stopped)),
        );
        let past = NOW_MS - 1;
        let later = NOW_MS + 60_000;
        // Each run: its plan's request, as (state, expiry), when stored.
        let runs: [(&str, Option<(&str, u64)>); 5] = [
            ("run_PW", Some(("pending", later))),
            ("run_PD", Some(("denied", later))),
            ("run_PE", Some(("pending", past))),
            ("run_PR", Some(("approved", later))),
            ("run_PL", None),
        ];
        for (run_id, request) in runs {
            journal
                .run_started(RunRecord::new(run_id, "python").wall_ms(1000))
                .await;
            journal
                .run_state(run_id, RunStateKind::AwaitingPlanApproval)
                .await;
            let Some((state, expires)) = request else {
                continue;
            };
            let approval_id = format!("apr_{run_id}");
            store
                .put_suspended(&SuspendedRow {
                    run_id: run_id.to_owned(),
                    user: "local".to_owned(),
                    approval_id: approval_id.clone(),
                    sequence: 0,
                    taken: false,
                    wall_ms: 1000,
                    claimer: None,
                    lease_until_ms: 0,
                    live_until_ms: 0,
                    holder: None,
                    sealed: vec![1],
                    answer: None,
                    also: Vec::new(),
                })
                .await
                .expect("stored");
            sqlx::query(
                "INSERT INTO approvals (approval_id, state, expires_at_ms, data) \
                 VALUES (?1, ?2, ?3, '{}')",
            )
            .bind(&approval_id)
            .bind(state)
            .bind(i64::try_from(expires).expect("ms"))
            .execute(store.pool())
            .await
            .expect("a request");
        }
        // run_PR's plan was approved and it went on: its claimer took the
        // row, then stopped. `runs` reads the claim from the row (ruling 1
        // of the architect's read of #396 at `e838de3c`).
        let claimed = store
            .take_suspended(
                "run_PR",
                "apr_run_PR",
                &Claim {
                    claimer: "srv_a".to_owned(),
                    now_ms: NOW_MS,
                    ..Default::default()
                },
            )
            .await
            .expect("take")
            .expect("claimed");
        assert_eq!(claimed.lease_until_ms, NOW_MS + 1000 + LEASE_GRACE_MS);
        journal.run_state("run_PR", RunStateKind::Running).await;
        journal.flush().await.expect("flush");
        let reader = JournalReader::open(&path).await.expect("reader");
        let status = |run_id: &'static str, now_ms: u64| {
            let reader = &reader;
            async move {
                let query = RunQuery {
                    now_ms,
                    since_ms: None,
                    status: None,
                    run_id: Some(run_id.to_owned()),
                    limit: 1,
                };
                reader.runs(&query).await.expect("runs")[0].status.clone()
            }
        };
        assert_eq!(status("run_PW", NOW_MS).await, "waiting");
        assert_eq!(status("run_PD", NOW_MS).await, "denied");
        assert_eq!(status("run_PE", NOW_MS).await, "expired");
        assert_eq!(status("run_PL", NOW_MS).await, "waiting");
        let far = NOW_MS + 30 * 24 * 60 * 60 * 1000;
        assert_eq!(
            status("run_PW", far).await,
            "expired",
            "a stored plan wait is never abandoned"
        );
        assert_eq!(status("run_PL", far).await, "abandoned");
        assert_eq!(status("run_PR", NOW_MS).await, "running");
        assert_eq!(
            status("run_PR", NOW_MS + 1000 + LEASE_GRACE_MS + 1).await,
            "interrupted"
        );
    }

    /// Ruling 1 of the architect's read of #396 at `e838de3c`: `runs list`
    /// reads a stored run's row as `doctor` does, so they agree for every
    /// state a script's row can be in, on the test clock: what `runs list`
    /// prints (and lists it under with `--status`), whether `doctor` counts
    /// it interrupted, and whether it counts it among the runs waiting for
    /// a resume. A run given back by its claimer (`taken = 1`, lease 0) is
    /// `waiting`, at once and after its wall time plus 30 s, though its
    /// claimer journaled `running`. A one-call run's row, which its claimer
    /// gives back untaken, reads the same. A run whose chain has its end
    /// while its row keeps no answer (its claimer stopped between the two,
    /// item 4 of the architect's read at `0507dcb3`) is ended for both:
    /// `ok`, and in neither count, its row claimed or no claim holding it.
    #[tokio::test]
    async fn app_006_runs_list_and_doctor_agree_on_every_row_state() {
        use crate::{Claim, SuspendedRow, SuspendedStore as _};

        #[derive(Debug, Clone, Copy, PartialEq)]
        enum Row {
            NeverClaimed,
            Claimed,
            GivenBack,
            ClaimedAgain,
            Ended,
            CallGivenBack,
            EndedNotKept,
            EndedUntaken,
        }
        // The run's wall time, as its start records it, and its row's: 60 s
        // before the run starts, then the run.
        const WALL: u64 = 1_000;
        const ROW_WALL: u64 = 60_000 + WALL;
        const DAY: u64 = 24 * 60 * 60 * 1000;
        // Claimed at `NOW_MS`, and for `ClaimedAgain` again at `again`.
        let lease = NOW_MS + ROW_WALL + LEASE_GRACE_MS;
        let again = NOW_MS + 5_000;
        let lease_again = again + ROW_WALL + LEASE_GRACE_MS;
        // The run's wall time and 30 s past its claimer's `running`: where
        // the journal alone read a claim as interrupted, before its lease.
        let past_wall = NOW_MS + WALL + LEASE_GRACE_MS + 1;
        // At a time: what `runs list` prints, `doctor`'s interrupted count,
        // and its count of the runs waiting for a resume.
        type Check = (u64, &'static str, u64, u64);
        let cases: [(Row, Vec<Check>); 8] = [
            (
                Row::NeverClaimed,
                vec![(NOW_MS, "waiting", 0, 1), (lease, "waiting", 0, 1)],
            ),
            (
                Row::Claimed,
                vec![
                    (NOW_MS, "running", 0, 0),
                    (past_wall, "running", 0, 0),
                    (lease - 1, "running", 0, 0),
                    (lease, "interrupted", 1, 0),
                ],
            ),
            (
                Row::GivenBack,
                vec![
                    (NOW_MS, "waiting", 0, 1),
                    (past_wall, "waiting", 0, 1),
                    (lease, "waiting", 0, 1),
                ],
            ),
            (
                Row::ClaimedAgain,
                vec![
                    (again, "running", 0, 0),
                    (lease_again - 1, "running", 0, 0),
                    (lease_again, "interrupted", 1, 0),
                ],
            ),
            (Row::Ended, vec![(NOW_MS, "ok", 0, 0), (lease, "ok", 0, 0)]),
            (
                Row::CallGivenBack,
                vec![
                    (NOW_MS, "waiting", 0, 1),
                    (past_wall, "waiting", 0, 1),
                    (lease, "waiting", 0, 1),
                ],
            ),
            (
                Row::EndedNotKept,
                vec![(NOW_MS, "ok", 0, 0), (lease, "ok", 0, 0)],
            ),
            (
                Row::EndedUntaken,
                vec![(NOW_MS, "ok", 0, 0), (lease, "ok", 0, 0)],
            ),
        ];
        for (case, checks) in cases {
            let dir = tempfile::tempdir().expect("dir");
            let path = dir.path().join("journal.db");
            let store = Arc::new(SqliteStore::open(&path).await.expect("store"));
            let journal = Journal::new(
                store.clone(),
                JournalConfig::default().clock(Arc::new(Stopped)),
            );
            let run_id = "run_R";
            let mode = if matches!(case, Row::CallGivenBack | Row::EndedUntaken) {
                "direct"
            } else {
                "code"
            };
            journal
                .run_started(RunRecord::new(run_id, "python").wall_ms(WALL).mode(mode))
                .await;
            journal.run_state(run_id, RunStateKind::Suspended).await;
            store
                .put_suspended(&SuspendedRow {
                    run_id: run_id.to_owned(),
                    user: "local".to_owned(),
                    approval_id: "apr_R".to_owned(),
                    sequence: 1,
                    taken: false,
                    wall_ms: ROW_WALL,
                    claimer: None,
                    lease_until_ms: 0,
                    live_until_ms: 0,
                    holder: None,
                    sealed: vec![1],
                    answer: None,
                    also: Vec::new(),
                })
                .await
                .expect("stored");
            // Its request, approved: what a claimer takes the row for.
            sqlx::query(
                "INSERT INTO approvals (approval_id, state, expires_at_ms, data) \
                 VALUES ('apr_R', 'approved', ?1, '{}')",
            )
            .bind(i64::try_from(NOW_MS + DAY).expect("ms"))
            .execute(store.pool())
            .await
            .expect("a request");
            let claim = |now_ms: u64| Claim {
                claimer: "srv_a".to_owned(),
                now_ms,
                ..Default::default()
            };
            if case != Row::NeverClaimed {
                let taken = store
                    .take_suspended(run_id, "apr_R", &claim(NOW_MS))
                    .await
                    .expect("take")
                    .expect("taken");
                assert_eq!(taken.lease_until_ms, lease, "{case:?}");
                // The claimer goes on: `running`, as `running_again` journals.
                journal.run_state(run_id, RunStateKind::Running).await;
                match case {
                    Row::GivenBack | Row::ClaimedAgain => {
                        assert!(store.end_lease(run_id, &taken.held()).await.expect("ended"))
                    }
                    Row::CallGivenBack => assert!(
                        store
                            .give_back(run_id, &taken.held())
                            .await
                            .expect("given back")
                    ),
                    // Its end journaled, then its claimer stops before it
                    // keeps the answer: the row stays claimed, no answer.
                    Row::EndedNotKept => {
                        journal
                            .run_finished(RunFinished::new(run_id, RunEnd::Done))
                            .await;
                    }
                    // The same, with the row no claim holds: the state the
                    // count of runs waiting for a resume reads.
                    Row::EndedUntaken => {
                        journal
                            .run_finished(RunFinished::new(run_id, RunEnd::Done))
                            .await;
                        assert!(
                            store
                                .give_back(run_id, &taken.held())
                                .await
                                .expect("given back")
                        );
                    }
                    Row::Ended => {
                        journal
                            .run_finished(RunFinished::new(run_id, RunEnd::Done))
                            .await;
                        assert!(
                            store
                                .put_answer(run_id, b"ANSWER", &taken.held())
                                .await
                                .expect("kept")
                        );
                    }
                    Row::NeverClaimed | Row::Claimed => {}
                }
                if case == Row::ClaimedAgain {
                    store
                        .take_suspended(run_id, "apr_R", &claim(again))
                        .await
                        .expect("take")
                        .expect("taken again");
                    journal.run_state(run_id, RunStateKind::Running).await;
                }
            }
            journal.flush().await.expect("flush");
            let reader = JournalReader::open(&path).await.expect("reader");
            for (now_ms, status, interrupted, waiting) in checks {
                let query = RunQuery {
                    now_ms,
                    since_ms: None,
                    status: None,
                    run_id: Some(run_id.to_owned()),
                    limit: 1,
                };
                let listed = reader.runs(&query).await.expect("runs");
                let seen = (
                    listed[0].status.as_str(),
                    reader.interrupted_runs(now_ms).await.expect("count"),
                    reader.suspended_runs(now_ms).await.expect("count"),
                );
                assert_eq!(
                    seen,
                    (status, interrupted, waiting),
                    "{case:?} at NOW_MS + {}",
                    now_ms - NOW_MS
                );
                for other in ["waiting", "running", "interrupted", "ok"] {
                    let filtered = RunQuery {
                        status: Some(other.to_owned()),
                        run_id: None,
                        ..query.clone()
                    };
                    assert_eq!(
                        reader.runs(&filtered).await.expect("runs").len(),
                        usize::from(other == status),
                        "{case:?} at NOW_MS + {}: --status {other}",
                        now_ms - NOW_MS
                    );
                }
            }
        }
    }

    /// B of the architect's delta read of #466 at `30ecad76`: a request
    /// closed for a run that ended on another request's missing row is no
    /// request that expired. A stored run with one lists as `closed` in
    /// `runs list` and `runs show`, whatever its other request says, and
    /// `doctor` does not count it as waiting for a person: nobody is asked,
    /// and the next claimer ends it.
    #[tokio::test]
    async fn app_006_a_stored_run_with_a_closed_request_lists_as_closed() {
        use crate::{AlsoWaits, ApprovalStore as _, SuspendedRow, SuspendedStore as _};

        for other in [None, Some("no row"), Some("pending"), Some("denied")] {
            let dir = tempfile::tempdir().expect("dir");
            let path = dir.path().join("journal.db");
            let store = Arc::new(SqliteStore::open(&path).await.expect("store"));
            let journal = Journal::new(
                store.clone(),
                JournalConfig::default().clock(Arc::new(Stopped)),
            );
            let run_id = "run_R";
            journal
                .run_started(RunRecord::new(run_id, "python").wall_ms(1000).mode("code"))
                .await;
            journal.run_state(run_id, RunStateKind::Suspended).await;
            store
                .put_suspended(&SuspendedRow {
                    run_id: run_id.to_owned(),
                    user: "local".to_owned(),
                    approval_id: "apr_closed".to_owned(),
                    sequence: 1,
                    taken: false,
                    wall_ms: 1000,
                    claimer: None,
                    lease_until_ms: 0,
                    live_until_ms: 0,
                    holder: None,
                    sealed: vec![1],
                    answer: None,
                    also: other
                        .iter()
                        .map(|_| AlsoWaits {
                            approval_id: "apr_other".to_owned(),
                            sequence: 2,
                        })
                        .collect(),
                })
                .await
                .expect("stored");
            let mut requests = vec![("apr_closed", "pending")];
            requests.extend(
                other
                    .filter(|state| *state != "no row")
                    .map(|state| ("apr_other", state)),
            );
            for (id, state) in requests {
                let expires = NOW_MS + 60_000;
                let data = json!({
                    "approval_id": id, "run_id": run_id, "user": "local", "kind": "call",
                    "text": "a request", "created_ms": 0, "expires_at_ms": expires,
                    "items": [], "state": state, "tokens": {},
                });
                sqlx::query(
                    "INSERT INTO approvals (approval_id, state, expires_at_ms, data) \
                     VALUES (?1, ?2, ?3, ?4)",
                )
                .bind(id)
                .bind(state)
                .bind(i64::try_from(expires).expect("ms"))
                .bind(data.to_string())
                .execute(store.pool())
                .await
                .expect("a request");
            }
            store
                .close_approval("apr_closed", NOW_MS)
                .await
                .expect("close")
                .expect("closed");
            journal.flush().await.expect("flush");
            let reader = JournalReader::open(&path).await.expect("reader");
            let query = RunQuery {
                now_ms: NOW_MS,
                since_ms: None,
                status: None,
                run_id: Some(run_id.to_owned()),
                limit: 1,
            };
            let shown = reader
                .run(run_id, NOW_MS)
                .await
                .expect("run")
                .expect("shown")
                .0
                .status;
            assert_eq!(
                (
                    reader.runs(&query).await.expect("runs")[0].status.as_str(),
                    shown.as_str(),
                    reader.suspended_runs(NOW_MS).await.expect("count"),
                    reader.suspended_script_runs(NOW_MS).await.expect("count"),
                ),
                ("closed", "closed", 0, 0),
                "the other request: {other:?}: runs list, runs show, and doctor's counts"
            );
        }
    }

    /// #459: a stored run's request with no row in `approvals` has not
    /// refused its call. A resume reads it as unanswered and replays the
    /// run, and nothing else ends the run (the builder's read on #459,
    /// criterion 1), so the request is open. `runs list`, `runs show` and
    /// both of `doctor`'s counts of runs waiting for a resume read every
    /// pair of states two requests can be in the same way, either request
    /// the row's own: `waiting` while any request is open (no row
    /// included), `denied` once none is and one was denied, else
    /// `expired`. One request alone reads the same, in a script's run and
    /// a one-call run (which only the count of all stored runs counts),
    /// and in a journal from before `suspended_requests`.
    #[tokio::test]
    async fn app_006_runs_list_and_doctor_agree_on_every_pair_of_request_states() {
        use crate::{AlsoWaits, SuspendedRow, SuspendedStore as _};

        #[derive(Debug, Clone, Copy, PartialEq)]
        enum Request {
            Pending,
            Approved,
            Denied,
            Expired,
            ApprovalPastExpiry,
            // A request nobody answered, past its expiry, before anything
            // wrote `expired` on its row (`approvals.rs` does that when it
            // next reads it): expired, not open (#464's read, #466).
            PendingPastExpiry,
            NoRow,
        }
        const ALL: [Request; 7] = [
            Request::Pending,
            Request::Approved,
            Request::Denied,
            Request::Expired,
            Request::ApprovalPastExpiry,
            Request::PendingPastExpiry,
            Request::NoRow,
        ];
        let past = NOW_MS - 1;
        let later = NOW_MS + 60_000;
        // data.md, "Several requests": what a run with these requests lists
        // as at `NOW_MS`.
        let expected = |requests: &[Request]| {
            if requests.iter().any(|request| {
                matches!(
                    request,
                    Request::Pending | Request::Approved | Request::NoRow
                )
            }) {
                "waiting"
            } else if requests.contains(&Request::Denied) {
                "denied"
            } else {
                "expired"
            }
        };
        // Each case: the run's requests, the row's own first, and its mode.
        let mut cases: Vec<(Vec<Request>, &str)> =
            ALL.iter().map(|&request| (vec![request], "code")).collect();
        cases.push((vec![Request::NoRow], "direct"));
        for first in ALL {
            for second in ALL {
                cases.push((vec![first, second], "code"));
            }
        }
        for (requests, mode) in cases {
            let dir = tempfile::tempdir().expect("dir");
            let path = dir.path().join("journal.db");
            let store = Arc::new(SqliteStore::open(&path).await.expect("store"));
            let journal = Journal::new(
                store.clone(),
                JournalConfig::default().clock(Arc::new(Stopped)),
            );
            let run_id = "run_R";
            journal
                .run_started(RunRecord::new(run_id, "python").wall_ms(1000).mode(mode))
                .await;
            journal.run_state(run_id, RunStateKind::Suspended).await;
            let id = |n: usize| format!("apr_R_{n}");
            store
                .put_suspended(&SuspendedRow {
                    run_id: run_id.to_owned(),
                    user: "local".to_owned(),
                    approval_id: id(0),
                    sequence: 1,
                    taken: false,
                    wall_ms: 1000,
                    claimer: None,
                    lease_until_ms: 0,
                    live_until_ms: 0,
                    holder: None,
                    sealed: vec![1],
                    answer: None,
                    also: (1..requests.len())
                        .map(|n| AlsoWaits {
                            approval_id: id(n),
                            sequence: u64::try_from(n).expect("small") + 1,
                        })
                        .collect(),
                })
                .await
                .expect("stored");
            for (n, request) in requests.iter().enumerate() {
                let (state, expires) = match request {
                    Request::Pending => ("pending", later),
                    Request::Approved => ("approved", later),
                    Request::Denied => ("denied", later),
                    Request::Expired => ("expired", past),
                    Request::ApprovalPastExpiry => ("approved", past),
                    Request::PendingPastExpiry => ("pending", past),
                    Request::NoRow => continue,
                };
                sqlx::query(
                    "INSERT INTO approvals (approval_id, state, expires_at_ms, data) \
                     VALUES (?1, ?2, ?3, '{}')",
                )
                .bind(id(n))
                .bind(state)
                .bind(i64::try_from(expires).expect("ms"))
                .execute(store.pool())
                .await
                .expect("a request");
            }
            journal.flush().await.expect("flush");
            let status = expected(&requests);
            let waiting = u64::from(status == "waiting");
            let script_waiting = if mode == "code" { waiting } else { 0 };
            let journals: &[bool] = if requests.len() == 1 {
                &[false, true]
            } else {
                &[false]
            };
            for &before in journals {
                if before {
                    sqlx::query("DROP TABLE suspended_requests")
                        .execute(store.pool())
                        .await
                        .expect("dropped");
                }
                let case = format!(
                    "{requests:?} ({mode}){}",
                    if before {
                        ", before suspended_requests"
                    } else {
                        ""
                    }
                );
                let reader = JournalReader::open(&path).await.expect("reader");
                let query = RunQuery {
                    now_ms: NOW_MS,
                    since_ms: None,
                    status: None,
                    run_id: Some(run_id.to_owned()),
                    limit: 1,
                };
                let seen = (
                    reader.runs(&query).await.expect("runs")[0].status.clone(),
                    reader
                        .run(run_id, NOW_MS)
                        .await
                        .expect("run")
                        .expect("shown")
                        .0
                        .status,
                    reader.interrupted_runs(NOW_MS).await.expect("count"),
                    reader.suspended_runs(NOW_MS).await.expect("count"),
                    reader.suspended_script_runs(NOW_MS).await.expect("count"),
                );
                assert_eq!(
                    seen,
                    (
                        status.to_owned(),
                        status.to_owned(),
                        0,
                        waiting,
                        script_waiting
                    ),
                    "{case}: runs list, runs show, and doctor's counts"
                );
                for other in ["waiting", "denied", "expired"] {
                    let filtered = RunQuery {
                        status: Some(other.to_owned()),
                        run_id: None,
                        ..query.clone()
                    };
                    assert_eq!(
                        reader.runs(&filtered).await.expect("runs").len(),
                        usize::from(other == status),
                        "{case}: --status {other}"
                    );
                }
            }
        }
    }

    /// APP-006 criterion 9: a run whose last state waits for a person lists
    /// as `waiting`, never `abandoned`, however long it waits; once resumed,
    /// its wall time counts from the resume.
    #[tokio::test]
    async fn app_006_a_run_that_waits_lists_as_waiting() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let journal = Journal::new(
            Arc::new(SqliteStore::open(&path).await.expect("store")),
            // The host's clock dates every record (#266).
            JournalConfig::default().clock(Arc::new(Stopped)),
        );
        journal
            .run_started(RunRecord::new("run_W", "python").wall_ms(1000))
            .await;
        journal
            .run_state("run_W", RunStateKind::AwaitingCallApproval)
            .await;
        journal.flush().await.expect("flush");
        let reader = JournalReader::open(&path).await.expect("reader");
        let status = |now_ms: u64| {
            let reader = &reader;
            async move {
                let query = RunQuery {
                    now_ms,
                    since_ms: None,
                    status: None,
                    run_id: Some("run_W".to_owned()),
                    limit: 1,
                };
                reader.runs(&query).await.expect("runs")[0].status.clone()
            }
        };
        let far = NOW_MS + 30 * 24 * 60 * 60 * 1000;
        assert_eq!(status(NOW_MS).await, "waiting");
        journal.run_state("run_W", RunStateKind::Suspended).await;
        journal.flush().await.expect("flush");
        assert_eq!(
            status(far).await,
            "waiting",
            "a suspended run is never abandoned"
        );
        // Resumed: running, then interrupted only past its wall time and the
        // claim's lease grace after the resume: `resume_run` continues it (A2
        // of the review of #280).
        journal.run_state("run_W", RunStateKind::Running).await;
        journal.flush().await.expect("flush");
        let resumed = NOW_MS;
        assert_eq!(status(resumed).await, "running");
        assert_eq!(status(resumed + 1000 + LEASE_GRACE_MS).await, "running");
        assert_eq!(
            status(resumed + 1000 + LEASE_GRACE_MS + 1).await,
            "interrupted"
        );
        journal
            .run_finished(RunFinished::new("run_W", RunEnd::Done))
            .await;
        journal.flush().await.expect("flush");
        assert_eq!(status(far).await, "ok");
        let entries = journal.entries("run_W").await.expect("entries");
        let states: Vec<&Value> = entries
            .iter()
            .filter(|e| e.kind == EntryKind::RunState)
            .map(|e| &e.data["state"])
            .collect();
        assert_eq!(
            states,
            [
                &json!("awaiting_call_approval"),
                &json!("suspended"),
                &json!("running")
            ]
        );
        verify_chain(&entries).expect("the chain holds");
    }

    #[tokio::test]
    async fn jrn_001_a_segment_with_more_runs_than_the_chain_cap_keeps_every_chain_whole() {
        // Ruling 1 on #393: the writer's chain cache is cleared only between
        // writes, never while a group is built. A cap of 4, and one segment
        // (a current-thread runtime: the writer runs only at the flush)
        // with 10 runs, their records interleaved. Then one more record
        // each, after the cache was cleared. Every chain is whole.
        let store = Arc::new(MemoryStore::new());
        let journal = Journal::with_chain_cap(store.clone(), JournalConfig::default(), 4);
        let runs: Vec<String> = (0..10).map(|n| format!("run-{n}")).collect();
        for run_id in &runs {
            journal.run_started(RunRecord::new(run_id, "python")).await;
        }
        for run_id in &runs {
            journal
                .call(CallRecord::new(run_id, 1, "svc.fetch", json!({"n": 1})))
                .await;
        }
        journal.flush().await.expect("the segment is stored");
        assert_eq!(journal.held_runs().await.chains, 0, "10 runs, a cap of 4");
        for run_id in &runs {
            journal
                .call(CallRecord::new(run_id, 2, "svc.fetch", json!({"n": 2})))
                .await;
        }
        journal.flush().await.expect("the next records are stored");
        assert!(journal.held_runs().await.chains <= 4);
        for run_id in &runs {
            let entries = store.entries(run_id).await.expect("entries");
            assert_eq!(entries.len(), 3, "{run_id}: {entries:#?}");
            verify_chain(&entries).expect("the chain holds");
        }
    }

    /// Refuses every append holding a call record of a run whose id starts
    /// with `refused-`: a store failure in the middle of those runs.
    struct RefusesSome(MemoryStore);

    #[async_trait]
    impl Store for RefusesSome {
        /// It keeps no suspended runs.
        async fn append_held(
            &self,
            _run_id: &str,
            _entries: &[crate::Entry],
            _results: &[crate::SealedResult],
            _own: &crate::OwnRow,
        ) -> Result<bool, crate::StoreError> {
            Err(crate::StoreError::new("this store keeps no suspended runs"))
        }

        async fn append(&self, entries: &[Entry]) -> Result<(), StoreError> {
            if entries
                .iter()
                .any(|e| e.kind == EntryKind::Call && e.run_id.starts_with("refused-"))
            {
                return Err(StoreError::new("disk I/O error"));
            }
            self.0.append(entries).await
        }

        async fn entries(&self, run_id: &str) -> Result<Vec<Entry>, StoreError> {
            self.0.entries(run_id).await
        }
    }

    /// #468, the architect's condition on the journal side (acceptance of
    /// the site table): a run's store failure is that run's own. Run A's
    /// records are refused (`refused-` in its id), run B's stored.
    /// - B's `flush_run`, before and after anything else, is `Ok`: B is
    ///   never told of A's failure.
    /// - A whole-journal `flush` reports A's failure, named by its run,
    ///   and does not use it up: A's own `flush_run` returns A's error,
    ///   with the store's message, every time it is called after.
    /// - What a whole-journal `flush` reported, it does not report again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn jrn_001_a_runs_failure_is_reported_to_that_run_every_time_and_to_no_other() {
        let store = Arc::new(RefusesSome(MemoryStore::new()));
        let journal = Journal::new(store, JournalConfig::default());
        let (failed, other) = ("refused-A", "run-B");
        for run_id in [failed, other] {
            journal.run_started(RunRecord::new(run_id, "python")).await;
            journal
                .call(CallRecord::new(run_id, 1, "svc.fetch", json!({"n": 1})))
                .await;
        }
        journal
            .flush_run(other)
            .await
            .expect("B is not told of A's failure");
        let whole = journal.flush().await.expect_err("A failed");
        assert!(
            whole.to_string().contains(failed),
            "not named by its run: {whole}"
        );
        for time in 1..=2 {
            let own = journal.flush_run(failed).await.expect_err("A failed");
            assert!(
                own.to_string().contains("disk I/O error"),
                "A's own flush, time {time}, without the store's message: {own}"
            );
        }
        journal
            .flush_run(other)
            .await
            .expect("B is still not told of A's failure");
        journal
            .flush()
            .await
            .expect("nothing failed since the last whole-journal flush");
    }

    /// #468, the architect's yes to its design note, point 1: two runs fail,
    /// each for a reason of its own. The whole-journal flush names both,
    /// once; each run's own flush gives its own reason, before and after,
    /// and never the other's; and a failure after that flush is news.
    #[tokio::test]
    async fn jrn_001_two_runs_failures_are_each_told_to_their_run_and_once_to_the_whole_flush() {
        let journal = Journal::new(Arc::new(MemoryStore::new()), JournalConfig::default());
        fail_run(&journal.shared, "run_a", "reason one");
        fail_run(&journal.shared, "run_b", "reason two");
        // A run's first failure is the one it is told.
        fail_run(&journal.shared, "run_b", "a later reason");
        let own = async |run: &str, reason: &str, other: &str| {
            let error = journal.flush_run(run).await.expect_err(run).to_string();
            assert!(error.contains(run) && error.contains(reason), "{error}");
            assert!(!error.contains(other), "{run} was told: {error}");
        };
        own("run_a", "reason one", "reason two").await;
        own("run_b", "reason two", "reason one").await;
        let whole = journal.flush().await.expect_err("both failed").to_string();
        assert!(
            whole.contains("run run_a: reason one; run run_b: reason two"),
            "{whole}"
        );
        assert!(!whole.contains("a later reason"), "{whole}");
        journal.flush().await.expect("each is reported once");
        own("run_a", "reason one", "reason two").await;
        own("run_b", "reason two", "reason one").await;
        fail_run(&journal.shared, "run_c", "reason three");
        let whole = journal.flush().await.expect_err("run_c").to_string();
        assert!(whole.contains("run run_c: reason three"), "{whole}");
        assert!(
            !whole.contains("run_a") && !whole.contains("run_b"),
            "{whole}"
        );

        // A run whose end is stored is no longer held, and the whole flush
        // still tells of it, once: the first such run, and how many more.
        for run in ["run_a", "run_d", "run_e", "run_f"] {
            fail_run(&journal.shared, run, "reason four");
            journal
                .run_finished(RunFinished::new(run, RunEnd::Failed))
                .await;
            journal.flush_run(run).await.expect("its end is stored");
        }
        let whole = journal.flush().await.expect_err("three ended").to_string();
        assert!(
            whole.contains("run run_d: reason four; and 2 more ended runs"),
            "{whole}"
        );
        assert!(!whole.contains("run_a"), "reported before: {whole}");
        journal.flush().await.expect("each is reported once");
    }

    /// #468, item 2 of the architect's 8109177920: the whole flush names
    /// eight of the failed runs that have not ended, the first by run id,
    /// and counts the others. Every one is reported by it, named or not,
    /// and each run is still told its own reason.
    #[tokio::test]
    async fn jrn_001_a_whole_flush_names_eight_failed_runs_and_counts_the_rest() {
        let journal = Journal::new(Arc::new(MemoryStore::new()), JournalConfig::default());
        let runs: Vec<String> = (0..10).map(|n| format!("run_{n}")).collect();
        for run in runs.iter().rev() {
            fail_run(&journal.shared, run, "one reason");
        }
        let whole = journal.flush().await.expect_err("ten failed").to_string();
        let named = runs[..8].iter().map(|run| format!("run {run}: one reason"));
        let named = named.collect::<Vec<_>>().join("; ");
        assert!(whole.contains(&format!("{named}; and 2 more")), "{whole}");
        for run in &runs[8..] {
            assert!(!whole.contains(run.as_str()), "{run} is named: {whole}");
        }
        journal.flush().await.expect("each is reported once");
        for run in &runs {
            let own = journal.flush_run(run).await.expect_err(run).to_string();
            assert!(
                own.contains(run.as_str()) && own.contains("one reason"),
                "{own}"
            );
        }
    }

    /// Item 4 of the architect's read of #519 (8083933200): a lost claim
    /// drops its own claimer's records, and no other's. `approval_invalid`
    /// (the tamper record) and `approval_delivery_failed` are written by
    /// whoever checks an answer or delivers a request, which holds no claim:
    /// both are stored in the process whose claimer lost the run, during its
    /// claim, once it is lost and once it let go. Its own record is not.
    #[tokio::test]
    async fn app_006_a_lost_claim_drops_no_record_of_a_path_that_holds_no_claim() {
        let store = Arc::new(MemoryStore::new());
        let journal = Journal::new(store, JournalConfig::default());
        let run = "run_lost";
        journal.run_started(RunRecord::new(run, "python")).await;
        journal.flush().await.expect("stored");
        // No row holds this claim.
        let held = Held {
            claimer: "srv_a".to_owned(),
            lease_until_ms: 1,
        };
        let claimer = journal.claimer(run);
        journal.under_claim(&claimer, &held);
        for (step, after) in ["claimed", "lost", "let go"].into_iter().zip(1..) {
            match step {
                "claimed" => {}
                "lost" => {
                    journal.run_state(run, RunStateKind::Running).await;
                    journal.flush_run(run).await.expect_err("the claim is lost");
                }
                _ => journal.let_go(run),
            }
            journal
                .approval_invalid(ApprovalInvalid {
                    run_id: run.to_owned(),
                    approval_id: "apr_1".to_owned(),
                    reason: "wrong_binding".to_owned(),
                })
                .await;
            journal
                .approval_delivery_failed(DeliveryFailed {
                    run_id: run.to_owned(),
                    approval_id: "apr_1".to_owned(),
                    channel: "terminal".to_owned(),
                    error: "status 500".to_owned(),
                    capped: false,
                })
                .await;
            journal.wait_stored().await;
            let entries = journal.entries(run).await.expect("entries");
            let count = |kind| entries.iter().filter(|entry| entry.kind == kind).count();
            assert_eq!(
                count(EntryKind::ApprovalInvalid),
                after,
                "{step}: {entries:?}"
            );
            assert_eq!(
                count(EntryKind::ApprovalDeliveryFailed),
                after,
                "{step}: {entries:?}"
            );
            assert_eq!(count(EntryKind::RunState), 0, "{step}: the claimer's own");
        }
    }

    /// Item 1 of the same read, the held records themselves: while a
    /// claimer lets go of its run, a decision does not return, so no call is
    /// sent on it, and a flush of the run waits, while another run's records
    /// are stored. The store's answer then settles both: written in order,
    /// or dropped with the decision refused, as they are when the claimer
    /// let go of a row that the store still has (8246666209 on #781), and
    /// every queue slot is free again. A process that claimed the run anew meanwhile writes at once.
    #[tokio::test]
    async fn app_006_records_held_while_a_claimer_lets_go_are_settled_once() {
        for how in [LetGo::Removed, LetGo::Left, LetGo::Lost, LetGo::Kept] {
            let store = Arc::new(MemoryStore::new());
            let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
            let slots = journal.shared.slots.available_permits();
            let run = "run_1";
            let mut row = SuspendedRow {
                run_id: run.to_owned(),
                user: "local".to_owned(),
                approval_id: "apr_1".to_owned(),
                sequence: 1,
                taken: false,
                wall_ms: 0,
                claimer: None,
                lease_until_ms: 0,
                live_until_ms: 0,
                holder: None,
                sealed: vec![1],
                answer: None,
                also: Vec::new(),
            };
            assert!(store.put_suspended(&row).await.expect("put"));
            let claim = Claim {
                claimer: "srv_a".to_owned(),
                now_ms: 0,
                ..Default::default()
            };
            row = store
                .take_suspended(run, "apr_1", &claim)
                .await
                .expect("claim")
                .expect("the row");
            let held = row.held();
            let claimer = journal.claimer(run);
            journal.under_claim(&claimer, &held);
            let start = journal.run_started(RunRecord::new(run, "python"));
            journal.as_runner(&claimer, start).await;
            assert!(journal.leave_claim(run, &held), "{how:?}");
            journal.wait_leaving().await;

            let args = json!({"n": 1});
            let call = journal.call(CallRecord::new(run, 1, "svc.fetch", args.clone()));
            journal.as_runner(&claimer, call).await;
            let policy = Policy::new(vec![Rule::new("all", Verdict::Allow)]).expect("policy");
            let in_force = InForce::of(policy);
            let gate = Gate::new(journal.clone());
            let (call, state) = (Call::new("svc.fetch", args).sequence(1), RunState::new(run));
            let mut decided =
                Box::pin(journal.as_runner(&claimer, gate.check_fixed(&in_force, &call, &state)));
            let mut flushed = Box::pin(journal.flush_run(run));
            let short = Duration::from_millis(50);
            assert!(
                tokio::time::timeout(short, &mut decided).await.is_err(),
                "{how:?}: a call was decided while its claimer let go"
            );
            assert!(
                tokio::time::timeout(short, &mut flushed).await.is_err(),
                "{how:?}: a flush did not wait for the run's held records"
            );
            journal.run_started(RunRecord::new("run_2", "python")).await;
            journal.flush_run("run_2").await.expect("another run");
            assert_eq!(journal.entries("run_2").await.expect("entries").len(), 1);
            assert_eq!(journal.entries(run).await.expect("entries").len(), 1);

            journal.settle_claim(run, &held, how);
            let lost = matches!(how, LetGo::Lost | LetGo::Left);
            let decided = decided.await;
            assert_eq!(matches!(decided, Outcome::Allowed(_)), !lost, "{how:?}");
            assert_eq!(flushed.await.is_err(), lost, "{how:?}");
            let entries = journal.entries(run).await.expect("entries");
            assert_eq!(
                entries.len(),
                if lost { 1 } else { 3 },
                "{how:?}: {entries:?}"
            );
            verify_chain(&entries).expect("the chain verifies");
            assert_eq!(journal.shared.slots.available_permits(), slots, "{how:?}");
            let claims = lock(&journal.shared.claims);
            assert!(claims.leaving.is_empty(), "{how:?}");
            let under = claims.under.get(run).map(|claim| claim.lost);
            let want = match how {
                LetGo::Removed | LetGo::Left => None,
                LetGo::Lost => Some(true),
                LetGo::Kept => Some(false),
            };
            assert_eq!(under, want, "{how:?}: the run's claim");
        }
    }

    /// A of the architect's 8085417356: however many other claims a process
    /// loses, a claimer that lost its own never writes again. It learned of
    /// the loss only by a dropped record. Its next decision is an error, so
    /// its call is not sent, and nothing of it is stored.
    #[tokio::test]
    async fn app_006_a_lost_claimer_never_writes_however_many_claims_are_lost() {
        let store = Arc::new(MemoryStore::new());
        let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
        let run = "run_first";
        let held = |claimer: &str| Held {
            claimer: claimer.to_owned(),
            lease_until_ms: 1,
        };
        // Its row is another claimer's: the store refuses its records.
        let claimer = journal.claimer(run);
        journal.under_claim(&claimer, &held("srv_a"));
        let start = journal.run_started(RunRecord::new(run, "python"));
        journal.as_runner(&claimer, start).await;
        journal.flush().await.expect("no store failure");
        assert!(journal.claim_lost(run));
        let mut others = Vec::new();
        for n in 0..5_000 {
            let other = format!("run_{n}");
            others.push(journal.claimer(&other));
            journal.settle_claim(&other, &held("srv_a"), LetGo::Lost);
        }
        assert_eq!(journal.claimed_run_ids().len(), 5_001, "each claim is lost");
        let args = json!({"n": 1});
        let call = journal.call(CallRecord::new(run, 1, "svc.fetch", args.clone()));
        journal.as_runner(&claimer, call).await;
        let policy = Policy::new(vec![Rule::new("all", Verdict::Allow)]).expect("policy");
        let in_force = InForce::of(policy);
        let gate = Gate::new(journal.clone());
        let (call, state) = (Call::new("svc.fetch", args).sequence(1), RunState::new(run));
        let decided = journal
            .as_runner(&claimer, gate.check_fixed(&in_force, &call, &state))
            .await;
        assert!(
            !matches!(decided, Outcome::Allowed(_)),
            "a call was allowed for a claimer that lost its run"
        );
        assert!(journal.ensure_writable(run).is_err());
        journal.flush().await.expect("no store failure");
        let entries = journal.entries(run).await.expect("entries");
        assert!(entries.is_empty(), "written under no claim: {entries:?}");
    }

    /// Item 4 of the same read, by A of 8085417356: a run's claim, lost or
    /// held, is kept while a claimer of the run is at work, and not after.
    /// Of two claimers of one run, the first to go leaves it.
    #[tokio::test]
    async fn app_006_a_claim_is_kept_as_long_as_its_claimers_work() {
        let journal = Journal::new(Arc::new(MemoryStore::new()), JournalConfig::default());
        let held = Held {
            claimer: "srv_a".to_owned(),
            lease_until_ms: 1,
        };
        for lost in [true, false] {
            let (first, second) = (journal.claimer("run_1"), journal.claimer("run_1"));
            journal.under_claim(&first, &held);
            if lost {
                journal.settle_claim("run_1", &held, LetGo::Lost);
                journal.let_go("run_1");
            }
            drop(first);
            assert_eq!(journal.claimed_run_ids(), ["run_1"], "lost: {lost}");
            assert_eq!(journal.claim_lost("run_1"), lost);
            drop(second);
            assert!(journal.claimed_run_ids().is_empty(), "lost: {lost}");
            assert!(lock(&journal.shared.claims).at_work.is_empty());
        }
    }

    /// Items 4 and 8 of the architect's 8088191475 on #519. A run whose last
    /// claimer is dropped has no claim here, also when the store's answer to
    /// that claimer comes after: a loss, or a store call with no answer. And
    /// a run claimed anew is under the new claim, not the lost one.
    #[tokio::test]
    async fn app_006_no_claim_is_kept_for_a_run_with_no_claimer() {
        let journal = Journal::new(Arc::new(MemoryStore::new()), JournalConfig::default());
        let held = |lease_until_ms| Held {
            claimer: "srv_a".to_owned(),
            lease_until_ms,
        };
        for leaves in [false, true] {
            for how in [LetGo::Removed, LetGo::Left, LetGo::Lost, LetGo::Kept] {
                let what = format!("{how:?}, leaving: {leaves}");
                let claimer = journal.claimer("run_1");
                journal.under_claim(&claimer, &held(1));
                assert!(!leaves || journal.leave_claim("run_1", &held(1)));
                drop(claimer);
                journal.settle_claim("run_1", &held(1), how);
                assert!(journal.claimed_run_ids().is_empty(), "{what}");
                assert!(!journal.claim_lost("run_1"), "{what}");
                assert!(lock(&journal.shared.claims).leaving.is_empty(), "{what}");
            }
        }

        let (older, newer) = (journal.claimer("run_2"), journal.claimer("run_2"));
        journal.under_claim(&older, &held(1));
        journal.settle_claim("run_2", &held(1), LetGo::Lost);
        assert!(journal.claim_lost("run_2"));
        journal.under_claim(&newer, &held(2));
        assert!(!journal.claim_lost("run_2"), "claimed again");
        journal.settle_claim("run_2", &held(1), LetGo::Lost);
        assert!(!journal.claim_lost("run_2"), "the older claim's loss again");
    }

    /// D of 8085417356: two claimers of one run in one process. The older
    /// one's store call says that its claim was lost while the newer one
    /// lets go of the run: the newer one's records are not the older's, and
    /// its claim is kept when the store did not answer.
    #[tokio::test]
    async fn app_006_an_older_claims_loss_is_not_a_newer_ones() {
        for how in [LetGo::Removed, LetGo::Kept] {
            let store = Arc::new(MemoryStore::new());
            let journal = Journal::new(store.clone(), JournalConfig::default());
            let run = "run_1";
            assert!(store.put_suspended(&free_row(run)).await.expect("put"));
            let claim = Claim {
                claimer: "srv_a".to_owned(),
                now_ms: 0,
                ..Default::default()
            };
            let taken = store.take_suspended(run, "apr_1", &claim).await;
            let newer = taken.expect("claim").expect("the row").held();
            let older = Held {
                claimer: "srv_a".to_owned(),
                lease_until_ms: 1,
            };
            let claimer = journal.claimer(run);
            journal.under_claim(&claimer, &newer);
            assert!(journal.leave_claim(run, &newer));
            journal.settle_claim(run, &older, LetGo::Lost);
            assert!(!journal.claim_lost(run), "{how:?}: the newer claim");
            let start = journal.run_started(RunRecord::new(run, "python"));
            journal.as_runner(&claimer, start).await;
            journal.settle_claim(run, &newer, how);
            journal.flush_run(run).await.expect("stored");
            assert!(!journal.claim_lost(run), "{how:?}");
            let entries = journal.entries(run).await.expect("entries");
            assert_eq!(entries.len(), 1, "{how:?}: the newer claimer's record");
        }
    }

    /// E of 8085417356: a record queued before a claimer let go is refused
    /// by the store while it lets go, and the store call then fails. The
    /// claim is lost all the same: what waited is dropped, and the run's
    /// flush and mark say so.
    #[tokio::test]
    async fn app_006_a_refusal_while_a_claimer_lets_go_is_its_loss() {
        let journal = Journal::new(Arc::new(MemoryStore::new()), JournalConfig::default());
        let run = "run_1";
        let held = Held {
            claimer: "srv_a".to_owned(),
            lease_until_ms: 1,
        };
        // Its row is not this claim's: it has none here.
        let claimer = journal.claimer(run);
        journal.under_claim(&claimer, &held);
        let start = journal.run_started(RunRecord::new(run, "python"));
        journal.as_runner(&claimer, start).await;
        assert!(journal.leave_claim(run, &held));
        journal.wait_leaving().await;
        let state = journal.run_state(run, RunStateKind::Suspended);
        journal.as_runner(&claimer, state).await;
        journal.settle_claim(run, &held, LetGo::Kept);
        assert!(journal.claim_lost(run), "the refusal was forgotten");
        assert!(
            journal.flush_run(run).await.is_err(),
            "its records are lost"
        );
        assert!(journal.entries(run).await.expect("entries").is_empty());
    }

    /// The second journal note of 8083933200: two groups of one run in one
    /// pass, the run's under its claim and one that no claimer writes. The
    /// first is only a state of a run that another process ended meanwhile,
    /// so nothing of it is left to store; the second is built again on the
    /// stored end, and the chain verifies.
    #[tokio::test]
    async fn app_006_a_later_group_follows_what_another_process_stored() {
        let store = Arc::new(MemoryStore::new());
        let (a, b) = (
            Journal::new(store.clone(), JournalConfig::default()),
            Journal::new(store.clone(), JournalConfig::default()),
        );
        let run = "run_1";
        a.run_started(RunRecord::new(run, "python")).await;
        a.flush().await.expect("the run");
        assert!(store.put_suspended(&free_row(run)).await.expect("put"));
        let claim = Claim {
            claimer: "srv_a".to_owned(),
            now_ms: 0,
            ..Default::default()
        };
        let taken = store.take_suspended(run, "apr_1", &claim).await;
        let claimer = a.claimer(run);
        a.under_claim(&claimer, &taken.expect("claim").expect("the row").held());
        b.run_finished(RunFinished::new(run, RunEnd::Done)).await;
        b.flush().await.expect("b's end");
        // Both queued before the writer runs: this test has one thread.
        a.as_runner(&claimer, a.run_state(run, RunStateKind::Suspended))
            .await;
        a.approval_delivery_failed(DeliveryFailed {
            run_id: run.to_owned(),
            approval_id: "apr_1".to_owned(),
            channel: "terminal".to_owned(),
            error: "status 500".to_owned(),
            capped: false,
        })
        .await;
        a.flush().await.expect("a's records");
        let entries = store.entries(run).await.expect("entries");
        verify_chain(&entries).expect("the chain verifies");
        assert_eq!(entries.len(), 3, "{entries:?}");
    }

    /// Run `run_id`'s row, waiting on `apr_1`, claimed by nobody.
    fn free_row(run_id: &str) -> SuspendedRow {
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
            sealed: vec![1],
            answer: None,
            also: Vec::new(),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn jrn_001_a_run_that_lost_its_claim_keeps_no_state_once_forgotten() {
        // The architect's item 1 on #394: a live run whose answer came, and
        // that lost the claim to a resume elsewhere, writes nothing here
        // (A2 of the review of #280), so no stored `run_finished` or
        // `suspended` drops what the writer keeps for it. `Journal::forget`
        // at that return does: after it the run has no chain state, no
        // unmatched call and no ask. It writes nothing, and a failure mark
        // stays, since the run did not end here (ruling 3 on #393). It is
        // ordered after the run's records: a call record queued just before
        // it, not yet written, leaves nothing behind either.
        let store = Arc::new(RefusesSome(MemoryStore::new()));
        let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
        let policy = Policy::new(vec![Rule::new("ask", Verdict::Ask)]).expect("policy");
        let in_force = InForce::of(policy);
        let gate = Gate::new(journal.clone()).approvals(true);
        let (live, failed) = ("run-lost", "refused-lost");
        for run_id in [live, failed] {
            journal.run_started(RunRecord::new(run_id, "python")).await;
            journal
                .call(CallRecord::new(run_id, 1, "svc.fetch", json!({"n": 1})))
                .await;
        }
        let _ = journal.flush().await;
        assert!(journal.ensure_writable(failed).is_err(), "the failed run");
        let args = json!({"order": 7});
        journal
            .call(CallRecord::new(live, 2, "svc.refund", args.clone()))
            .await;
        let outcome = gate
            .check_fixed(
                &in_force,
                &Call::new("svc.refund", args).sequence(2),
                &RunState::new(live),
            )
            .await;
        assert!(matches!(outcome, Outcome::NeedsApproval(_)), "{outcome:?}");
        let held = journal.held_runs().await;
        assert!(
            held.chains >= 1 && held.unmatched_calls >= 1 && held.asked >= 1,
            "the live run, with an unused call and an open ask: {held:?}"
        );
        let stored = store.entries(live).await.expect("entries").len();

        // Queued, not written yet, when `forget` is called.
        journal
            .call(CallRecord::new(live, 3, "svc.fetch", json!({"n": 3})))
            .await;
        journal.forget(live);
        journal.forget(failed);
        let held = journal.held_runs().await;
        assert_eq!(
            held,
            HeldRuns {
                chains: 0,
                failed_runs: 1,
                unmatched_calls: 0,
                asked: 0
            },
            "after the lost claims: only the failed run's mark stays"
        );
        assert!(journal.ensure_writable(failed).is_err(), "still failed");
        let entries = store.entries(live).await.expect("entries");
        assert_eq!(
            entries.len(),
            stored + 1,
            "the call record queued before `forget`, and nothing else: {entries:#?}"
        );
        assert_eq!(entries.last().map(|e| e.kind), Some(EntryKind::Call));
        verify_chain(&entries).expect("the chain holds");
    }

    /// 8246834866 on #781, the writer's part of (iv) of #396's C: a claimer
    /// that was held past its lease goes on after a newer one of this process
    /// ended the run. Whatever it still journals, alone or together, is
    /// dropped or refused, and once it is written the writer keeps nothing
    /// for the run: no chain state, no call and no ask, though the stale
    /// claimer is still at work and forgets nothing. So also with a call it
    /// made before the newer one took the run.
    #[tokio::test]
    async fn app_006_a_stale_claimer_of_an_ended_run_leaves_nothing_in_the_writer() {
        #[derive(Clone, Copy, Debug)]
        enum Late {
            Nothing,
            State,
            Call,
            Readmitted,
            Decided,
            End,
        }
        let lates = [
            Late::Nothing,
            Late::State,
            Late::Call,
            Late::Readmitted,
            Late::Decided,
            Late::End,
        ];
        for (late, call_before) in lates
            .into_iter()
            .flat_map(|late| [(late, false), (late, true)])
        {
            let what = format!("{late:?}, a call before: {call_before}");
            let store = Arc::new(MemoryStore::new());
            let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
            let run = "run_1";
            let args = json!({"n": 1});
            let call = |sequence| CallRecord::new(run, sequence, "svc.fetch", args.clone());
            assert!(store.put_suspended(&free_row(run)).await.expect("put"));
            let claims = async |claimer: &str, now_ms| {
                let runner = journal.claimer(run);
                let claim = Claim {
                    claimer: claimer.to_owned(),
                    now_ms,
                    ..Default::default()
                };
                let taken = store.take_suspended(run, "apr_1", &claim).await;
                let held = taken.expect("claim").expect("the row").held();
                journal.under_claim(&runner, &held);
                runner
            };
            let stale = claims("srv_a", 0).await;
            let start = journal.run_started(RunRecord::new(run, "python"));
            journal.as_runner(&stale, start).await;
            if call_before {
                journal.as_runner(&stale, journal.call(call(1))).await;
            }
            journal.flush_run(run).await.expect("its own row");
            let newer = claims("srv_b", 1_000_000_000).await;
            let ends = journal.run_finished(RunFinished::new(run, RunEnd::Done));
            journal.as_runner(&newer, ends).await;
            journal.flush_run(run).await.expect("the newer one's end");
            drop(newer);
            let stored = journal.entries(run).await.expect("entries").len();

            let policy = Policy::new(vec![Rule::new("all", Verdict::Allow)]).expect("policy");
            let in_force = InForce::of(policy);
            let gate = Gate::new(journal.clone());
            let writes = async {
                match late {
                    Late::Nothing => {}
                    Late::State => journal.run_state(run, RunStateKind::Running).await,
                    Late::Call => journal.call(call(2)).await,
                    Late::Readmitted => journal.readmit(call(2)).await,
                    Late::Decided => {
                        journal.call(call(2)).await;
                        let checked = Call::new("svc.fetch", args.clone()).sequence(2);
                        let decided = gate
                            .check_fixed(&in_force, &checked, &RunState::new(run))
                            .await;
                        assert!(!matches!(decided, Outcome::Allowed(_)), "{what}");
                    }
                    Late::End => {
                        let end = RunFinished::new(run, RunEnd::Failed);
                        journal.run_finished(end).await;
                    }
                }
            };
            journal.as_runner(&stale, writes).await;
            assert_eq!(
                journal.held_runs().await,
                HeldRuns {
                    chains: 0,
                    failed_runs: 0,
                    unmatched_calls: 0,
                    asked: 0
                },
                "{what}"
            );
            let entries = journal.entries(run).await.expect("entries");
            assert_eq!(entries.len(), stored, "{what}: {entries:?}");
        }
    }

    /// Finding 1 of 8247893215 on #781: what waits beside a record that is
    /// refused is not refused with it. A claimer lets go of its row while a
    /// record of its run is held, and the row stays in the store. A flush of
    /// the whole journal that waits meanwhile reports the failed run, not a
    /// stopped writer; `wait_stored` returns only once a record of another
    /// run, queued before it, is stored; and a `forget` reaches the writer.
    #[tokio::test]
    async fn app_006_a_refused_record_takes_nothing_else_that_waits_with_it() {
        use futures_util::FutureExt as _;

        #[derive(Clone, Copy, Debug)]
        enum Waits {
            Flush,
            WaitStored,
            Forget,
        }
        for waits in [Waits::Flush, Waits::WaitStored, Waits::Forget] {
            let store = Arc::new(MemoryStore::new());
            let journal = Journal::new(store.clone(), JournalConfig::default());
            let run = "run_1";
            assert!(store.put_suspended(&free_row(run)).await.expect("put"));
            let claim = Claim {
                claimer: "srv_a".to_owned(),
                now_ms: 0,
                ..Default::default()
            };
            let taken = store.take_suspended(run, "apr_1", &claim).await;
            let held = taken.expect("claim").expect("the row").held();
            let runner = journal.claimer(run);
            journal.under_claim(&runner, &held);
            let start = journal.run_started(RunRecord::new(run, "python"));
            journal.as_runner(&runner, start).await;
            assert_eq!(journal.held_runs().await.chains, 1, "{waits:?}");
            assert!(journal.leave_claim(run, &held), "{waits:?}");
            let state = journal.run_state(run, RunStateKind::Running);
            journal.as_runner(&runner, state).await;
            assert!(store.give_back(run, &held).await.expect("given back"));
            let settles = || journal.settle_claim(run, &held, LetGo::Left);

            match waits {
                Waits::Flush => {
                    let mut flush = Box::pin(journal.flush());
                    assert!((&mut flush).now_or_never().is_none());
                    settles();
                    let error = flush.await.expect_err("the run failed").to_string();
                    assert!(error.contains(run) && error.contains(LEFT), "{error}");
                }
                Waits::WaitStored => {
                    // The writer has this test's thread only while it waits,
                    // so nothing is stored before `wait_stored` does.
                    journal.run_started(RunRecord::new("run_2", "python")).await;
                    let mut stored = Box::pin(journal.wait_stored());
                    assert!((&mut stored).now_or_never().is_none());
                    settles();
                    stored.await;
                    let entries = store.entries("run_2").await.expect("entries");
                    assert_eq!(entries.len(), 1, "another run's record");
                }
                Waits::Forget => {
                    journal
                        .as_runner(&runner, async { journal.forget(run) })
                        .await;
                    settles();
                    assert_eq!(journal.held_runs().await.chains, 0, "not forgotten");
                }
            }
            let entries = journal.entries(run).await.expect("entries");
            assert_eq!(entries.len(), 1, "{waits:?}: the refused state");
        }
    }

    /// What a live run journals while it claims the row it stored, or while
    /// it stores the run again, is written under the row it has then: stored
    /// when the store's row is that one, and dropped when it is another's.
    #[tokio::test]
    async fn app_006_a_record_held_meanwhile_is_written_under_the_row_it_gets() {
        for (claims, its_own) in [(true, true), (true, false), (false, true), (false, false)] {
            let what = format!("claims: {claims}, its own row: {its_own}");
            let store = Arc::new(MemoryStore::new());
            let journal = Journal::new(store.clone(), JournalConfig::default());
            let run = "run_1";
            let live = SuspendedRow {
                live_until_ms: 1_000,
                ..free_row(run)
            };
            assert!(store.put_suspended(&live).await.expect("put"));
            let runner = journal.claimer(run);
            journal.row_stored(&runner, &live);
            let start = journal.run_started(RunRecord::new(run, "python"));
            journal.as_runner(&runner, start).await;
            assert!(journal.leave_row(&runner), "{what}");
            journal.wait_leaving().await;
            let state = journal.run_state(run, RunStateKind::Running);
            journal.as_runner(&runner, state).await;
            if claims {
                let claim = Claim {
                    claimer: "srv_a".to_owned(),
                    now_ms: 1_000_000,
                    ..Default::default()
                };
                let taken = store.take_suspended(run, "apr_1", &claim).await;
                let mut held = taken.expect("claim").expect("the row").held();
                held.lease_until_ms += u64::from(!its_own);
                journal.under_claim(&runner, &held);
            } else {
                let again = SuspendedRow {
                    sealed: vec![1 + u8::from(!its_own)],
                    ..live
                };
                journal.row_stored(&runner, &again);
            }
            let flushed = journal.as_runner(&runner, journal.flush_run(run));
            assert_eq!(flushed.await.is_ok(), its_own, "{what}");
            let entries = journal.entries(run).await.expect("entries");
            assert_eq!(entries.len(), 1 + usize::from(its_own), "{what}");
        }
    }

    /// The same while the newer claimer still runs the run: the stale one's
    /// open call and its ask go with its next record, and no empty entry of
    /// the run stays for them.
    #[tokio::test]
    async fn app_006_a_lost_runners_calls_and_asks_leave_no_entry_in_the_writer() {
        let journal = Arc::new(Journal::new(
            Arc::new(MemoryStore::new()),
            JournalConfig::default(),
        ));
        let run = "run_1";
        let policy = Policy::new(vec![Rule::new("ask", Verdict::Ask)]).expect("policy");
        let in_force = InForce::of(policy);
        let gate = Gate::new(journal.clone()).approvals(true);
        let args = json!({"n": 1});
        let call = |sequence| CallRecord::new(run, sequence, "svc.fetch", args.clone());
        let stale = journal.claimer(run);
        let before = async {
            journal.run_started(RunRecord::new(run, "python")).await;
            journal.call(call(1)).await;
            journal.call(call(2)).await;
            let asks = Call::new("svc.fetch", args.clone()).sequence(2);
            let asked = gate
                .check_fixed(&in_force, &asks, &RunState::new(run))
                .await;
            assert!(matches!(asked, Outcome::NeedsApproval(_)), "{asked:?}");
        };
        journal.as_runner(&stale, before).await;
        let held = journal.held_runs().await;
        assert_eq!((held.unmatched_calls, held.asked), (1, 1), "{held:?}");

        let row = SuspendedRow {
            live_until_ms: 1,
            ..free_row(run)
        };
        journal.row_stored(&stale, &row);
        let newer = journal.claimer(run);
        let claim = Held {
            claimer: "srv_b".to_owned(),
            lease_until_ms: 1,
        };
        journal.under_claim(&newer, &claim);
        journal.as_runner(&stale, journal.call(call(3))).await;
        let held = journal.held_runs().await;
        assert_eq!((held.unmatched_calls, held.asked), (0, 0), "{held:?}");
    }

    /// #544 with GAT-009 (8265781738 on #781): an answer decided again that
    /// asks again leaves its call open under the runner whose decision it is,
    /// not under the one that asked first. `srv_a`'s call asks; `srv_b`
    /// claims the run and decides the answer, under a policy that asks. Then
    /// one of them writes a record on a row that is no longer its own, and
    /// what the writer keeps of its calls is dropped.
    /// - `srv_a`: the answer to the second ask, `srv_b`'s, takes the call.
    /// - `srv_b`, once `srv_c` has claimed the run: the second ask is gone,
    ///   and an answer to it takes nothing.
    ///
    /// The mutant: the second ask kept with the runner of the first.
    #[tokio::test]
    async fn app_006_a_second_ask_is_kept_with_the_runner_that_decided_the_answer() {
        for dropped in ["srv_a", "srv_b"] {
            let store = Arc::new(MemoryStore::new());
            let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
            let run = "run_1";
            let args = json!({"n": 1});
            let record = |sequence| CallRecord::new(run, sequence, "svc.fetch", args.clone());
            let call = || Call::new("svc.fetch", args.clone()).sequence(1);
            let state = RunState::new(run);
            let under = |verdict| {
                InForce::of(Policy::new(vec![Rule::new("rule", verdict)]).expect("policy"))
            };
            let (asking, allowing) = (under(Verdict::Ask), under(Verdict::Allow));
            let gate = Gate::new(journal.clone()).approvals(true);
            assert!(store.put_suspended(&free_row(run)).await.expect("put"));
            let claims = async |claimer: &str, now_ms| {
                let runner = journal.claimer(run);
                let claim = Claim {
                    claimer: claimer.to_owned(),
                    now_ms,
                    ..Default::default()
                };
                let taken = store.take_suspended(run, "apr_1", &claim).await;
                let held = taken.expect("claim").expect("the row").held();
                journal.under_claim(&runner, &held);
                runner
            };
            let asks = async |runner: &Claimer, call: Call| {
                let decided = gate.check_fixed(&asking, &call, &state);
                match journal.as_runner(runner, decided).await {
                    Outcome::NeedsApproval(ticket) => ticket.decision().id.clone(),
                    other => panic!("{dropped}: no ask: {other:?}"),
                }
            };

            let a = claims("srv_a", 0).await;
            let start = journal.run_started(RunRecord::new(run, "python"));
            journal.as_runner(&a, start).await;
            journal.as_runner(&a, journal.call(record(1))).await;
            let first = asks(&a, call()).await;
            journal.flush_run(run).await.expect("its own row");
            let b = claims("srv_b", 1_000_000_000).await;
            let second = asks(&b, call().answering(first)).await;
            assert_eq!(journal.held_runs().await.asked, 1, "{dropped}");

            let (loses, decides) = if dropped == "srv_a" {
                (a.clone(), b.clone())
            } else {
                (b.clone(), claims("srv_c", 2_000_000_000).await)
            };
            journal.as_runner(&loses, journal.call(record(2))).await;
            let kept = usize::from(dropped == "srv_a");
            assert_eq!(journal.held_runs().await.asked, kept, "{dropped}");

            let answer = call().answering(second);
            let answer = gate.check_fixed(&allowing, &answer, &state);
            let answered = journal.as_runner(&decides, answer).await;
            assert_eq!(
                matches!(answered, Outcome::Allowed(_)),
                dropped == "srv_a",
                "{dropped}: {answered:?}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn jrn_001_the_writer_keeps_no_state_for_a_run_that_ended_or_suspended() {
        // #393, criterion 4, with the architect's answers on #393: a
        // long-lived `serve` does not grow with the runs it ran. 200 runs;
        // each has a call record no decision used and, unless it failed, an
        // ask left unanswered. Every fifth run's call record is refused by
        // the store, so the run fails (criterion 5). Odd runs suspend (a
        // stored `run_state` of `suspended`, no `run_finished`); even runs
        // end.
        // - After that the journal keeps no chain state, no unmatched call
        //   and no ask for any of them. A failure mark stays for exactly the
        //   failed runs that suspended (ruling 3: no mark is dropped before
        //   this process stores the run's `run_finished`).
        // - Once those runs end too, no failure mark is left.
        let journal = Arc::new(Journal::new(
            Arc::new(RefusesSome(MemoryStore::new())),
            JournalConfig::default(),
        ));
        let policy = Policy::new(vec![Rule::new("ask", Verdict::Ask)]).expect("policy");
        let in_force = InForce::of(policy);
        let gate = Gate::new(journal.clone()).approvals(true);
        let run_of = |n: u32| {
            if n.is_multiple_of(5) {
                format!("refused-{n}")
            } else {
                format!("run-{n}")
            }
        };
        let mut suspended_failed = 0;
        for n in 0..200 {
            let run_id = run_of(n);
            let failed = run_id.starts_with("refused-");
            let suspends = n % 2 == 1;
            journal.run_started(RunRecord::new(&run_id, "python")).await;
            journal
                .call(CallRecord::new(&run_id, 1, "svc.fetch", json!({"n": n})))
                .await;
            let _ = journal.flush().await;
            assert_eq!(
                journal.ensure_writable(&run_id).is_err(),
                failed,
                "{run_id}: writable after its records"
            );
            if !failed {
                let args = json!({"order": n});
                journal
                    .call(CallRecord::new(&run_id, 2, "svc.refund", args.clone()))
                    .await;
                let outcome = gate
                    .check_fixed(
                        &in_force,
                        &Call::new("svc.refund", args).sequence(2),
                        &RunState::new(&run_id),
                    )
                    .await;
                assert!(
                    matches!(outcome, Outcome::NeedsApproval(_)),
                    "{run_id}: {outcome:?}"
                );
            }
            if n == 1 {
                // The seam sees what a running run holds.
                let held = journal.held_runs().await;
                assert!(
                    held.chains >= 1 && held.unmatched_calls >= 1 && held.asked >= 1,
                    "a running run with an unused call and an open ask: {held:?}"
                );
            }
            if suspends {
                journal.run_state(&run_id, RunStateKind::Suspended).await;
                suspended_failed += usize::from(failed);
            } else {
                let end = if failed { RunEnd::Failed } else { RunEnd::Done };
                journal.run_finished(RunFinished::new(&run_id, end)).await;
            }
        }
        let _ = journal.flush().await;
        let held = journal.held_runs().await;
        assert_eq!(held.chains, 0, "chain states: {held:?}");
        assert_eq!(held.unmatched_calls, 0, "unmatched calls: {held:?}");
        assert_eq!(held.asked, 0, "asks: {held:?}");
        assert_eq!(
            held.failed_runs, suspended_failed,
            "failure marks: those of the failed runs that suspended, and no other: {held:?}"
        );

        for n in (1..200).step_by(2) {
            let run_id = run_of(n);
            let end = if run_id.starts_with("refused-") {
                RunEnd::Failed
            } else {
                RunEnd::Done
            };
            journal.run_finished(RunFinished::new(&run_id, end)).await;
        }
        let _ = journal.flush().await;
        let held = journal.held_runs().await;
        assert_eq!(
            held,
            HeldRuns {
                chains: 0,
                failed_runs: 0,
                unmatched_calls: 0,
                asked: 0
            },
            "after every run ended"
        );
    }
}
