//! `callgate runs` (JRN-002): the journal's runs, listed and shown. The
//! journal is opened read-only ([`JournalReader`]), so this works while
//! `callgate serve` writes it. What it returns is what the journal holds,
//! already redacted (CRD-003): no secret value is resolved or printed. The
//! JSON documents are the ones docs/reference/cli.md specifies, with no
//! other field.

pub mod stats;

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use callgate_journal::{
    ChainError, CheckedEntries, Entry, EntryKind, JournalReader, RunQuery, RunRow, StoreError,
};
pub use callgate_journal::{DEFAULT_WALL_MS, GRACE_MS};
use serde_json::{Map, Value, json};

pub use callgate_journal::JournalReader as Reader;

/// Shortest run id prefix the text view shows.
pub const SHORT_ID_CHARS: usize = 16;

/// Shortest prefix `runs show` takes.
pub const MIN_PREFIX_CHARS: usize = 6;

/// Most matches an ambiguous prefix names.
pub const MAX_MATCHES: usize = 20;

/// The journal could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunsError {
    message: String,
    code: &'static str,
}

impl RunsError {
    /// An `io_error` with `message`.
    fn io(message: String) -> Self {
        Self {
            message,
            code: "io_error",
        }
    }

    /// `io_error`, or `store_newer` for a store of a newer format (#531) and
    /// `store_busy` for a busy one (#638; cli.md, "Shared conventions").
    pub fn code(&self) -> &'static str {
        self.code
    }
}

/// The CLI code and the message of a store that did not open, or did not do
/// one command's work, by its error's type (#531, #638). `message` is what a
/// failure says. A busy store has its own words: nothing of what met it was
/// written, so a command that wrote something before it does not use this.
pub(crate) fn store_failure(
    error: &StoreError,
    message: impl Into<String>,
) -> (&'static str, String) {
    if error.is_newer() {
        ("store_newer", message.into())
    } else if error.is_busy() {
        (
            "store_busy",
            "the store was busy: another process, such as `callgate serve`, was writing to it \
             for longer than this command waits. Nothing in it was changed: run the same command \
             again"
                .to_owned(),
        )
    } else {
        ("io_error", message.into())
    }
}

impl fmt::Display for RunsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RunsError {}

impl From<StoreError> for RunsError {
    fn from(error: StoreError) -> Self {
        let (code, message) = store_failure(&error, error.to_string());
        Self { message, code }
    }
}

/// Opens the journal at `path` read-only. A journal that does not exist is
/// an error, and is not created. `config` is the main config file the path
/// came from, if any: a store callgate would refuse is refused here too
/// (#299).
pub async fn open(path: &Path, config: Option<&Path>) -> Result<JournalReader, RunsError> {
    if !path.exists() {
        return Err(RunsError::io(format!(
            "there is no journal at {}",
            path.display()
        )));
    }
    let cwd = std::env::current_dir().unwrap_or_default();
    crate::protected::journal_access(path, config, &cwd).map_err(RunsError::io)?;
    let reader = JournalReader::open(path).await.map_err(|error| {
        let shown = format!("cannot read the journal {}: {error}", path.display());
        let (code, message) = store_failure(&error, shown);
        RunsError { message, code }
    })?;
    let reader = proving_gone(reader, path).await;
    // The test stage `journal_reading`: the journal is open, and nothing is
    // read of it yet (#638).
    crate::approvals::terminal::hold_if_asked("journal_reading").await;
    Ok(reader)
}

/// `reader`, told which claimers of stored runs are proved gone by their
/// lock files beside the journal at `path` (#589, criterion 5): `runs` and
/// `doctor` read such a claim as past its lease. Each lock is tried and
/// let go at once; nothing is written or created.
pub(crate) async fn proving_gone(reader: JournalReader, path: &Path) -> JournalReader {
    let Some(held) = crate::held::Held::existing_beside(path) else {
        return reader;
    };
    let Ok(claimers) = reader.claimers().await else {
        return reader;
    };
    let gone: Vec<String> = claimers
        .into_iter()
        .filter(|id| held.prove(id) == crate::held::Proof::Gone)
        .collect();
    reader.proving_gone(&gone)
}

/// A run's status (cli.md, `callgate runs list`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Status {
    /// It finished.
    Ok,
    /// It failed, or its only call was refused before the gate.
    Error,
    /// The gate denied it (a direct or passthrough call), or a person
    /// denied the request a stored run waits for (derived until `serve`
    /// ends the run; Q6 on #280).
    Denied,
    /// It waits for an approval (Phase 2).
    Waiting,
    /// It has not ended, and its wall-time limit and [`GRACE_MS`] have not
    /// passed since it started.
    Running,
    /// It has not ended, though its wall-time limit and [`GRACE_MS`] have
    /// passed: callgate stopped (a crash, a kill) before it could record
    /// its end. Derived when the journal is read, never written.
    Abandoned,
    /// A stored run whose request expired with nobody answering: ended, or
    /// to be ended by `serve` when it next sees it (APP-006; Q6 on #280).
    /// Derived when the journal is read.
    Expired,
    /// A stored run one of whose requests is closed, not yet ended: another
    /// of its requests is missing from the store, and a claimer that began
    /// to end it stopped (#462). The next claimer ends it. Derived when the
    /// journal is read.
    Closed,
    /// A stored run that went on after its approval (live, or resumed),
    /// past its claim's lease with no end: callgate stopped mid-way, and
    /// `resume_run` continues it (APP-006; A2 of the review of #280).
    /// Derived when the journal is read, never written.
    Interrupted,
}

impl Status {
    /// Every status, as `--status` takes them.
    pub const ALL: &[Status] = &[
        Status::Ok,
        Status::Error,
        Status::Denied,
        Status::Waiting,
        Status::Running,
        Status::Abandoned,
        Status::Interrupted,
        Status::Expired,
        Status::Closed,
    ];

    /// `ok`, `error`, `denied`, `waiting`, `running`, `abandoned`,
    /// `interrupted`, `expired` or `closed`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Error => "error",
            Self::Denied => "denied",
            Self::Waiting => "waiting",
            Self::Running => "running",
            Self::Abandoned => "abandoned",
            Self::Interrupted => "interrupted",
            Self::Expired => "expired",
            Self::Closed => "closed",
        }
    }

    /// The status `name` names, if any.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|s| s.as_str() == name)
    }
}

/// One run, as `runs list` shows it.
#[derive(Debug, Clone, PartialEq)]
pub struct Summary {
    /// The whole id.
    pub id: String,
    /// When it started, in milliseconds since 1970 (UTC).
    pub started_ms: Option<u64>,
    /// The MCP client that started it, by its own name.
    pub client: Option<String>,
    /// Its conversation, when the client named one.
    pub conversation_id: Option<String>,
    /// `code`, `direct` or `passthrough`.
    pub mode: Option<String>,
    /// How it ended, or that it has not.
    pub status: Status,
    /// Its calls, refused ones included.
    pub calls: u64,
    /// Its calls the gate did not allow.
    pub denials: u64,
    /// How long it took; `None` while it has not ended.
    pub duration_ms: Option<u64>,
}

impl Summary {
    /// The run `row` lists. Its status is the journal reader's
    /// ([`RunQuery`]), so `runs list` and `runs show` judge it alike.
    fn new(row: RunRow) -> Self {
        Self {
            status: Status::parse(&row.status).unwrap_or(Status::Error),
            duration_ms: row
                .ended_ms
                .zip(row.started_ms)
                .map(|(end, start)| end.saturating_sub(start)),
            id: row.run_id,
            started_ms: row.started_ms,
            client: row.client,
            conversation_id: row.conversation_id,
            mode: row.mode,
            calls: row.calls,
            denials: row.denials,
        }
    }

    /// `started_at` as RFC 3339 in UTC, to the millisecond.
    pub fn started_at(&self) -> Option<String> {
        self.started_ms.and_then(rfc3339)
    }

    /// The run as `runs list --json` lists it.
    pub fn json(&self) -> Value {
        json!({
            "id": self.id,
            "started_at": self.started_at(),
            "client": self.client,
            "conversation_id": self.conversation_id,
            "mode": self.mode,
            "status": self.status.as_str(),
            "calls": self.calls,
            "denials": self.denials,
            "duration_ms": self.duration_ms,
        })
    }
}

/// `ms` since 1970 as RFC 3339 in UTC, to the millisecond:
/// `2026-11-02T23:40:01.123Z`.
pub fn rfc3339(ms: u64) -> Option<String> {
    let ts = jiff::Timestamp::from_millisecond(i64::try_from(ms).ok()?).ok()?;
    Some(ts.strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string())
}

/// `text`, an RFC 3339 time with an offset (`2026-11-02T23:40:01Z`), in
/// milliseconds since 1970; `None` when it is not one, or is before 1970.
pub fn parse_time(text: &str) -> Option<u64> {
    let ts: jiff::Timestamp = text.parse().ok()?;
    u64::try_from(ts.as_millisecond()).ok()
}

/// Which runs `runs list` lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    /// Only runs started at or after this, in milliseconds since 1970.
    pub since_ms: Option<u64>,
    /// Only runs with this status.
    pub status: Option<Status>,
    /// At most this many, the newest.
    pub limit: u32,
}

impl Default for Filter {
    fn default() -> Self {
        Self {
            since_ms: None,
            status: None,
            limit: 20,
        }
    }
}

/// A listed run, and its short id: a prefix of at least
/// [`SHORT_ID_CHARS`] characters that no other run in the journal has, as
/// long as every other run's in the listing, so they line up.
#[derive(Debug, Clone, PartialEq)]
pub struct Listed {
    /// The run.
    pub summary: Summary,
    /// Its short id, for the text view.
    pub short_id: String,
}

/// The runs `filter` selects, newest first, with their status as of
/// `now_ms`: filtered, sorted and limited by the journal's query, which
/// reads only the fields a listing shows (#131).
pub async fn list(
    reader: &JournalReader,
    filter: &Filter,
    now_ms: u64,
) -> Result<Vec<Listed>, RunsError> {
    let query = RunQuery {
        now_ms,
        since_ms: filter.since_ms,
        status: filter.status.map(|status| status.as_str().to_owned()),
        run_id: None,
        limit: filter.limit,
    };
    let runs: Vec<Summary> = reader
        .runs(&query)
        .await?
        .into_iter()
        .map(Summary::new)
        .collect();
    let mut chars = SHORT_ID_CHARS;
    for run in &runs {
        let (before, after) = reader.neighbours(&run.id).await?;
        chars = chars.max(short_chars(&run.id, before.as_deref(), after.as_deref()));
    }
    Ok(runs
        .into_iter()
        .map(|summary| Listed {
            short_id: summary.id.chars().take(chars).collect(),
            summary,
        })
        .collect())
}

/// The length in characters of `id`'s shortest prefix of at least
/// [`SHORT_ID_CHARS`] that neither the id `before` it nor the one `after`
/// it in sorted order starts with (the whole id if none is).
fn short_chars(id: &str, before: Option<&str>, after: Option<&str>) -> usize {
    let common = |other: &str| {
        id.chars()
            .zip(other.chars())
            .take_while(|(x, y)| x == y)
            .count()
    };
    let shared = before.map_or(0, common).max(after.map_or(0, common));
    (shared + 1).max(SHORT_ID_CHARS).min(id.chars().count())
}

/// What a prefix names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// One run.
    Found(String),
    /// No run.
    Missing,
    /// Several runs: up to [`MAX_MATCHES`] of them, and whether there are
    /// more.
    Ambiguous(Vec<String>, bool),
}

/// The run whose id is `prefix`, or the one id that starts with it.
pub async fn find(reader: &JournalReader, prefix: &str) -> Result<Lookup, RunsError> {
    let limit = u32::try_from(MAX_MATCHES + 1).unwrap_or(u32::MAX);
    let mut ids = reader.ids_with_prefix(prefix, limit).await?;
    Ok(match ids.len() {
        0 => Lookup::Missing,
        1 => Lookup::Found(ids.remove(0)),
        _ if ids.iter().any(|id| id == prefix) => Lookup::Found(prefix.to_owned()),
        n => {
            ids.truncate(MAX_MATCHES);
            Lookup::Ambiguous(ids, n > MAX_MATCHES)
        }
    })
}

/// One run in full, as `runs show` shows it.
#[derive(Debug, Clone, PartialEq)]
pub struct Detail {
    /// What `runs list` shows of it.
    pub summary: Summary,
    /// `python`; `None` for a direct or passthrough call.
    pub language: Option<String>,
    /// The isolation tier its script ran in.
    pub tier: Option<u64>,
    /// The SHA-256 of its whole script, redacted.
    pub script_hash: Option<String>,
    /// Its script, redacted, at most 1 MiB of it.
    pub script: Option<String>,
    /// The bytes of the whole script, when the journal keeps only its
    /// first 1 MiB.
    pub script_cut: Option<u64>,
    /// Entries of kinds this build does not know (a later phase's), left
    /// out.
    pub unknown_entries: usize,
    /// Whether its stored entries verify as one chain (#425).
    pub chain: ChainView,
    /// Bytes of the answer the client got.
    pub output_size: Option<u64>,
    /// What its script printed, as the client was shown it, redacted.
    pub output: Option<String>,
    /// The limit that stopped it (EXE-003).
    pub limit: Option<String>,
    /// `run_finished`'s `code`, for a run that did not end `done` with one,
    /// such as `too_many_denials` (APP-008; data.md, "Phase 2 records").
    pub code: Option<String>,
    /// For a run whose only call was refused before the gate, the
    /// refusal's code, such as `unknown_tool`.
    pub rejected: Option<String>,
    /// Its calls, by sequence.
    pub calls: Vec<CallView>,
    /// Its approval requests, decided or expired, in the order recorded
    /// (APP-003): each `approval` record, its times as RFC 3339.
    pub approvals: Vec<Value>,
    /// Its answers whose token authorized nothing: each `approval_invalid`
    /// record, its time as RFC 3339.
    pub approvals_invalid: Vec<Value>,
    /// The call sites that refused its script before it ran (#510): each
    /// `site_refused` record, its time as RFC 3339.
    pub refused_sites: Vec<Value>,
    /// The scoped grants its answers made (APP-004): each `grant` record,
    /// its times as RFC 3339.
    pub grants: Vec<Value>,
    /// Grant rows its calls read that failed their seal (R7 of the
    /// re-check of #289): each `grant_invalid` record, its time as RFC 3339.
    pub grants_invalid: Vec<Value>,
    /// Its grants whose revocations' own chains do not verify (#425).
    pub grant_chains: Vec<(String, ChainView)>,
    /// Its `type_check` record, its time as RFC 3339, when its script ran
    /// without its type check (EXE-005): `{"state": "unchecked", "cause"}`.
    pub type_check: Option<Value>,
    /// Its changes of state (APP-001, APP-006): each `run_state` record,
    /// its time as RFC 3339. A script run's start with `analyzing`, its
    /// plan and type check, with an approval channel or none (E2 of the
    /// architect's review of #251); a one-call run that never asked has
    /// none.
    pub states: Vec<Value>,
    /// The resubmissions that joined it while it waited (#341, criterion
    /// 7): each `{"at_ms", "conversation"}`, the conversation as the store
    /// keys it. None for a run never joined.
    pub joined: Vec<Value>,
    /// Its state now (runtime.md, "Run lifecycle"): its end's `state` once
    /// it ended, else its last `run_state`, else `running`.
    pub state: String,
    /// Its plan preview's note in `run_started` (APP-001), when it has one:
    /// `{"state": "skipped", "cause": "no_channel"}`.
    pub plan: Option<Value>,
}

/// A place in a chain where its stored entries do not verify, and why, in
/// one word ([`callgate_journal::ChainFault`]): never what an entry holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainPlace {
    /// The entry's place in the chain, from 0.
    pub entry: usize,
    /// Why.
    pub reason: &'static str,
}

impl ChainPlace {
    fn of(error: &ChainError) -> Self {
        Self {
            entry: error.position,
            reason: error.fault.as_str(),
        }
    }

    fn json(&self) -> Value {
        json!({"entry": self.entry, "reason": self.reason})
    }
}

/// Whether a chain's stored entries verify, as `runs show` says it (#425).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChainView {
    /// The first place where they do not; `None` when they verify.
    pub broken: Option<ChainPlace>,
    /// The entries left out of what is shown.
    pub left_out: Vec<ChainPlace>,
}

impl ChainView {
    fn of(found: &CheckedEntries) -> Self {
        Self {
            broken: found.broken.as_ref().map(ChainPlace::of),
            left_out: found.left_out.iter().map(ChainPlace::of).collect(),
        }
    }

    /// `{"verified": true}`, or `{"verified": false, "entry", "reason"}`
    /// with `left_out` when any entry is.
    pub fn json(&self) -> Value {
        let Some(broken) = &self.broken else {
            return json!({"verified": true});
        };
        let mut chain = broken.json();
        chain["verified"] = json!(false);
        if !self.left_out.is_empty() {
            chain["left_out"] = self.left_out.iter().map(ChainPlace::json).collect();
        }
        chain
    }
}

/// One call of a run.
#[derive(Debug, Clone, PartialEq)]
pub struct CallView {
    /// Its number in the run, from 1.
    pub seq: u64,
    /// `server.tool`, or the name a refused call asked for.
    pub tool: String,
    /// `direct` or `code`.
    pub caller: Option<String>,
    /// Its arguments, redacted; `null` for a call refused before the gate.
    pub arguments: Value,
    /// Whether anything in them was redacted.
    pub redacted: bool,
    /// `args_hash`, or `args_mac` when redacted, and its value.
    pub args_key: (&'static str, Value),
    /// The gate's decision; `None` for a call refused before the gate.
    pub decision: Option<DecisionView>,
    /// How it ended; `None` when it has no result (denied, or in flight).
    pub result: Option<ResultView>,
}

/// The gate's decision on a call.
#[derive(Debug, Clone, PartialEq)]
pub struct DecisionView {
    /// `allow`, `ask` or `deny`.
    pub verdict: String,
    /// Why it was not allowed.
    pub code: Option<String>,
    /// The matching rules.
    pub rules: Vec<String>,
    /// The call's labels it decided with, and where each came from
    /// (GAT-003).
    pub labels: Vec<LabelView>,
    /// The run taint it decided with, sorted (GAT-004).
    pub run_taint: Vec<String>,
    /// The conversation taint it decided with, sorted (GAT-005).
    pub conversation_taint: Vec<String>,
    /// The hash of the policy that decided.
    pub policy_hash: Option<String>,
    /// Every budget that applied, as the decision recorded it (GAT-007):
    /// `[{"id", "limit", "count", "resets_at"?}]`; `None` when none did.
    pub budgets: Option<Value>,
    /// What allowed it, on an allow: `rule`, `plan`, `approval` or `grant`
    /// (APP-002, APP-005; #528).
    pub allowed_by: Option<String>,
    /// The approval request its record names (#528, the architect's
    /// 8082030586 and 8083442223): the request or the run's plan that
    /// allowed it; the request that denied it or let it expire; one whose
    /// approval did not fit the call (`approval_unavailable`); or one whose
    /// approval a spent budget overruled (`budget_exceeded`).
    pub approval_id: Option<String>,
    /// The grant that allowed it (APP-004).
    pub grant_id: Option<String>,
    /// On an ask in a run whose approved plan did not answer it: the plan
    /// request and why it did not (APP-001).
    pub plan: Option<PlanMissView>,
    /// The ask this decision answered: the last `ask` entry before it
    /// (cli.md, #238 item 2; #528). `None` on an ask, and on a call that
    /// never asked.
    pub asked: Option<AskedView>,
    /// The decision entry's own id: shown only as `asked`'s.
    pub decision_id: Option<String>,
}

/// An ask that a later decision answered, as its own entry records it
/// (#528).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskedView {
    /// The ask's own decision record's id.
    pub decision_id: Option<String>,
    /// Its matching rules.
    pub rules: Vec<String>,
    /// Its code, if any.
    pub code: Option<String>,
    /// The run's approved plan that did not answer it, and why.
    pub plan: Option<PlanMissView>,
}

/// The run's approved plan, on an ask it did not answer (data.md, "Phase 2
/// records"; APP-001).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanMissView {
    /// The plan request's id.
    pub approval_id: Option<String>,
    /// Why the plan did not answer the ask (`expired`, `unbound`, …).
    pub state: Option<String>,
}

impl PlanMissView {
    fn of(value: &Value) -> Option<Self> {
        value.is_object().then(|| Self {
            approval_id: text(&value["approval_id"]),
            state: text(&value["state"]),
        })
    }

    fn json(&self) -> Value {
        json!({"approval_id": self.approval_id, "state": self.state})
    }
}

impl AskedView {
    fn json(&self) -> Value {
        let mut asked = json!({
            "decision_id": self.decision_id,
            "rules": self.rules,
            "code": self.code,
        });
        if let Some(plan) = &self.plan {
            asked["plan"] = plan.json();
        }
        asked
    }
}

/// One of a call's labels, as its decision records it (data.md, "Phase 2
/// records").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelView {
    /// The label.
    pub label: String,
    /// `source` or `sink`.
    pub kind: String,
    /// `operator`, `annotations`, `default` or `when`.
    pub from: String,
    /// The operator entry's pattern, or the `when` entry's condition.
    pub entry: Option<String>,
}

/// How a call ended.
#[derive(Debug, Clone, PartialEq)]
pub struct ResultView {
    /// `ok`, `tool_error`, `failed`, `abandoned`, `rejected`, or `unknown`
    /// for a call a resume found sent with no recorded result (JRN-004).
    pub status: String,
    /// Bytes of the result.
    pub size: Option<u64>,
    /// `result_hash`, or `result_mac` when redacted, and its value.
    pub hash_key: (&'static str, Value),
    /// How long it took.
    pub duration_ms: Option<u64>,
    /// When the journal recorded it, RFC 3339 in UTC to the millisecond: the
    /// call's end, so with `duration_ms` it gives the call's time on the
    /// wall (#445).
    pub at: Option<String>,
    /// The model-facing code of a call that did not succeed.
    pub error_code: Option<String>,
    /// Why a `server_unavailable` call was not made, as the result entry
    /// holds it: one of the causes callgate names
    /// ([`callgate_journal::SERVER_UNAVAILABLE_CAUSES`]; `stopping`: nothing
    /// was sent), or `None` (#445 follow-up).
    pub cause: Option<String>,
    /// How many times a resume served it from the recorded results
    /// (`replayed` records; JRN-004).
    pub replayed: u64,
    /// How the result was cut before the client got it (DAT-002):
    /// `{"handle", "total_bytes", "returned_bytes"}`, when it was.
    pub truncated: Option<Value>,
    /// What stands for a result its script could not be given, though the
    /// call was made (EXE-001, #788): `{"depth", "limit"}`, when it was.
    pub too_deep: Option<Value>,
}

impl Detail {
    /// The run as `runs show --json` shows it.
    pub fn json(&self) -> Value {
        let mut run = self.summary.json();
        if let Value::Object(fields) = &mut run {
            fields.insert("language".into(), json!(self.language));
            fields.insert("tier".into(), json!(self.tier));
            fields.insert("script_hash".into(), json!(self.script_hash));
            fields.insert("script".into(), json!(self.script));
            fields.insert("output_size".into(), json!(self.output_size));
            // cli.md, "runs show": the state now, and each `run_state`
            // record, for a run that had a plan preview or waited for a
            // person (APP-001, APP-006).
            fields.insert("state".into(), json!(self.state));
            if !self.states.is_empty() {
                fields.insert("states".into(), json!(self.states));
            }
            if let Some(plan) = &self.plan {
                fields.insert("plan".into(), plan.clone());
            }
            // EXE-005: a script that ran without its type check says why.
            if let Some(type_check) = &self.type_check {
                fields.insert("type_check".into(), type_check.clone());
            }
            // EXE-003, #409: the limit that stopped it, as the text view's
            // ` (limit: …)` names it; no field when none did.
            if let Some(limit) = &self.limit {
                fields.insert("limit".into(), json!(limit));
            }
            // Decision on #131: why a rejected run is an `error`.
            if let Some(code) = &self.rejected {
                fields.insert("reason".into(), json!("rejected"));
                fields.insert("code".into(), json!(code));
            } else if let Some(code) = &self.code {
                fields.insert("code".into(), json!(code));
            }
            if let Some(bytes) = self.script_cut {
                fields.insert("script_truncated".into(), json!(true));
                fields.insert("script_bytes".into(), json!(bytes));
            }
        }
        let mut document = json!({
            "run": run,
            "calls": self.calls.iter().map(CallView::json).collect::<Vec<_>>(),
            "output": self.output,
            "chain": self.chain.json(),
        });
        if self.unknown_entries > 0 {
            document["skipped_entries"] = json!(self.unknown_entries);
        }
        if !self.refused_sites.is_empty() {
            document["refused_sites"] = json!(self.refused_sites);
        }
        if !self.approvals.is_empty() {
            document["approvals"] = json!(self.approvals);
        }
        if !self.approvals_invalid.is_empty() {
            document["approvals_invalid"] = json!(self.approvals_invalid);
        }
        if !self.grants_invalid.is_empty() {
            document["grants_invalid"] = json!(self.grants_invalid);
        }
        if !self.grants.is_empty() {
            document["grants"] = json!(self.grants);
        }
        if !self.joined.is_empty() {
            document["joined"] = json!(self.joined);
        }
        document
    }
}

impl CallView {
    fn json(&self) -> Value {
        let mut call = Map::new();
        call.insert("seq".into(), json!(self.seq));
        call.insert("tool".into(), json!(self.tool));
        call.insert("caller".into(), json!(self.caller));
        call.insert("arguments".into(), self.arguments.clone());
        call.insert("redacted".into(), json!(self.redacted));
        call.insert(self.args_key.0.into(), self.args_key.1.clone());
        call.insert(
            "decision".into(),
            self.decision.as_ref().map_or(Value::Null, |d| {
                let mut decision = json!({
                    "verdict": d.verdict,
                    "code": d.code,
                    "rules": d.rules,
                    "labels": d.labels.iter().map(|l| {
                        let mut label = json!({"label": l.label, "kind": l.kind, "from": l.from});
                        if let Some(entry) = &l.entry {
                            label["entry"] = json!(entry);
                        }
                        label
                    }).collect::<Vec<_>>(),
                    "run_taint": d.run_taint,
                    "conversation_taint": d.conversation_taint,
                    "policy_hash": d.policy_hash,
                });
                // No field when no budget applied (data.md, "Phase 2 records").
                if let Some(budgets) = &d.budgets {
                    decision["budgets"] = budgets.clone();
                }
                // Who or what decided it, as its entry records it, and the
                // ask it answered (#528): no field where there is none.
                if let Some(allowed_by) = &d.allowed_by {
                    decision["allowed_by"] = json!(allowed_by);
                }
                if let Some(approval_id) = &d.approval_id {
                    decision["approval_id"] = json!(approval_id);
                }
                if let Some(grant_id) = &d.grant_id {
                    decision["grant_id"] = json!(grant_id);
                }
                if let Some(plan) = &d.plan {
                    decision["plan"] = plan.json();
                }
                if let Some(asked) = &d.asked {
                    decision["asked"] = asked.json();
                }
                decision
            }),
        );
        call.insert(
            "result".into(),
            self.result.as_ref().map_or(Value::Null, |r| {
                let mut result = Map::new();
                result.insert("status".into(), json!(r.status));
                result.insert("size".into(), json!(r.size));
                result.insert(r.hash_key.0.into(), r.hash_key.1.clone());
                result.insert("duration_ms".into(), json!(r.duration_ms));
                result.insert("at".into(), json!(r.at));
                result.insert("error_code".into(), json!(r.error_code));
                result.insert("cause".into(), json!(r.cause));
                result.insert("replayed".into(), json!(r.replayed));
                if let Some(truncated) = &r.truncated {
                    result.insert("truncated".into(), truncated.clone());
                }
                if let Some(too_deep) = &r.too_deep {
                    result.insert("too_deep".into(), too_deep.clone());
                }
                Value::Object(result)
            }),
        );
        Value::Object(call)
    }
}

/// Run `id` in full, with its status as of `now_ms`; `None` when the
/// journal has no such run.
pub async fn show(
    reader: &JournalReader,
    id: &str,
    now_ms: u64,
) -> Result<Option<Detail>, RunsError> {
    // One read transaction for the summary and the entries (#131).
    let Some((row, found)) = reader.run(id, now_ms).await? else {
        return Ok(None);
    };
    let given_back = row.given_back;
    let mut detail = detail(Summary::new(row), &found.entries, found.unknown);
    detail.chain = ChainView::of(&found);
    // A run its claimer gave back waits for a resume, as before the claim
    // (ruling 1 of the architect's read of #396 at `e838de3c`); its states
    // stay the journal's, the claimer's `running` included.
    if given_back {
        "suspended".clone_into(&mut detail.state);
    }
    // Kept beside the run's chain, which has one writer (#341).
    detail.joined = reader
        .suspended_joins(id)
        .await?
        .into_iter()
        .map(|join| {
            json!({"at_ms": join.at_ms, "conversation": join.conversation, "count": join.count})
        })
        .collect();
    // A grant's revocation is in a chain of its own, the grant's: shown
    // with the grant (F9 of the review of #289).
    for grant in &mut detail.grants {
        let Some(grant_id) = grant["grant_id"].as_str().map(str::to_owned) else {
            continue;
        };
        let (revoked, chain) = revocation(reader, &grant_id).await?;
        if let Some(revoked) = revoked {
            grant["revoked"] = revoked;
        }
        if chain.broken.is_some() {
            grant["chain"] = chain.json();
            detail.grant_chains.push((grant_id, chain));
        }
    }
    Ok(Some(detail))
}

/// Grant `grant_id`'s revocation (`grant_revoked`, APP-004), as `runs show`
/// shows it: who revoked it and when (`at`); `None` while it is not
/// revoked. And whether the grant's own chain, which holds it, verifies.
pub async fn revocation(
    reader: &JournalReader,
    grant_id: &str,
) -> Result<(Option<Value>, ChainView), RunsError> {
    let found = reader.chain(grant_id).await?;
    let revoked = found
        .entries
        .iter()
        .find(|entry| entry.kind == EntryKind::GrantRevoked)
        .map(|entry| with_times(&entry.data));
    Ok((revoked, ChainView::of(&found)))
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn text(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}

/// A decision's labels; an entry that is not a label record is left out.
fn label_views(value: &Value) -> Vec<LabelView> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    Some(LabelView {
                        label: text(&item["label"])?,
                        kind: text(&item["kind"])?,
                        from: text(&item["from"])?,
                        entry: text(&item["entry"]),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The run `summary` lists, in full from its `entries` (in index order), of
/// which `unknown` of other kinds were left out.
fn detail(summary: Summary, entries: &[Entry], unknown: usize) -> Detail {
    let of = |kind: EntryKind| entries.iter().find(|e| e.kind == kind).map(|e| &e.data);
    let started = of(EntryKind::RunStarted);
    let finished = of(EntryKind::RunFinished);
    let mut calls: BTreeMap<u64, CallView> = BTreeMap::new();
    let mut approvals = Vec::new();
    let mut approvals_invalid = Vec::new();
    let mut grants_invalid = Vec::new();
    let mut refused_sites = Vec::new();
    let mut grants = Vec::new();
    let mut type_check = None;
    let mut states = Vec::new();
    for entry in entries {
        let data = &entry.data;
        match entry.kind {
            EntryKind::Call => {
                let Some(seq) = data["sequence"].as_u64() else {
                    continue;
                };
                calls.insert(seq, call_view(seq, data));
            }
            EntryKind::Decision => {
                let mut decision = DecisionView {
                    verdict: text(&data["verdict"]).unwrap_or_default(),
                    code: text(&data["code"]),
                    rules: strings(&data["rules"]),
                    labels: label_views(&data["labels"]),
                    run_taint: strings(&data["run_taint"]),
                    conversation_taint: strings(&data["conversation_taint"]),
                    policy_hash: text(&data["policy_hash"]),
                    budgets: data.get("budgets").and_then(budgets_view),
                    allowed_by: text(&data["allowed_by"]),
                    approval_id: text(&data["approval_id"]),
                    grant_id: text(&data["grant_id"]),
                    plan: PlanMissView::of(&data["plan"]),
                    asked: None,
                    decision_id: text(&data["decision_id"]),
                };
                // By the call's sequence; an entry without one decides the
                // earliest undecided call of its tool.
                let seq = data["sequence"].as_u64().or_else(|| {
                    calls
                        .values()
                        .find(|c| {
                            c.decision.is_none() && c.result.is_none() && c.tool == data["tool"]
                        })
                        .map(|c| c.seq)
                });
                if let Some(call) = seq.and_then(|seq| calls.get_mut(&seq)) {
                    // The last ask before this entry is the ask it answered
                    // (#528): kept as `asked`, unless this is an ask too.
                    let before = call.decision.take();
                    if decision.verdict != "ask" {
                        decision.asked = before.and_then(|before| {
                            if before.verdict == "ask" {
                                Some(AskedView {
                                    decision_id: before.decision_id,
                                    rules: before.rules,
                                    code: before.code,
                                    plan: before.plan,
                                })
                            } else {
                                before.asked
                            }
                        });
                    }
                    call.decision = Some(decision);
                }
            }
            EntryKind::Result => {
                let Some(call) = data["sequence"]
                    .as_u64()
                    .and_then(|seq| calls.get_mut(&seq))
                else {
                    continue;
                };
                call.result = Some(result_view(data));
            }
            EntryKind::Replayed => {
                let result = data["sequence"]
                    .as_u64()
                    .and_then(|seq| calls.get_mut(&seq))
                    .and_then(|call| call.result.as_mut());
                if let Some(result) = result {
                    result.replayed += 1;
                }
            }
            EntryKind::Approval => approvals.push(with_times(data)),
            EntryKind::ApprovalInvalid => approvals_invalid.push(with_times(data)),
            EntryKind::SiteRefused => refused_sites.push(with_times(data)),
            EntryKind::Grant => grants.push(with_times(data)),
            EntryKind::GrantInvalid => grants_invalid.push(with_times(data)),
            EntryKind::TypeCheck => type_check = Some(with_times(data)),
            EntryKind::RunState => states.push(with_times(data)),
            EntryKind::RunStarted
            | EntryKind::RunFinished
            | EntryKind::ReadOutput
            | EntryKind::ApprovalDeliveryFailed
            // A revocation is in a chain of its own, the grant's, never a
            // run's.
            | EntryKind::GrantRevoked => {}
        }
    }
    let rejected = (finished.and_then(|f| f["state"].as_str()) == Some("rejected")).then(|| {
        calls
            .values()
            .filter_map(|call| call.result.as_ref())
            .find(|result| result.status == "rejected")
            .and_then(|result| result.error_code.clone())
            .unwrap_or_else(|| "rejected".to_owned())
    });
    let state = finished
        .and_then(|f| text(&f["state"]))
        .or_else(|| states.last().and_then(|s| text(&s["state"])))
        .unwrap_or_else(|| "running".to_owned());
    Detail {
        summary,
        rejected,
        language: started.and_then(|s| text(&s["language"])),
        tier: started.and_then(|s| s["tier"].as_u64()),
        script_hash: started.and_then(|s| text(&s["script_hash"])),
        script: started.and_then(|s| text(&s["script"])),
        script_cut: started
            .filter(|s| s["script_truncated"] == true)
            .and_then(|s| s["script_bytes"].as_u64()),
        unknown_entries: unknown,
        chain: ChainView::default(),
        output_size: finished.and_then(|f| f["output_size"].as_u64()),
        output: finished.and_then(|f| text(&f["output"])),
        limit: finished.and_then(|f| text(&f["limit"])),
        code: finished.and_then(|f| text(&f["code"])),
        calls: calls.into_values().collect(),
        approvals,
        approvals_invalid,
        refused_sites,
        grants,
        grants_invalid,
        grant_chains: Vec::new(),
        type_check,
        states,
        joined: Vec::new(),
        state,
        plan: started.and_then(|s| s.get("plan")).cloned(),
    }
}

/// A record's data with each `<name>_ms` time as an RFC 3339 `<name>`, as
/// `runs show` shows times: `at_ms` as `at`, `expires_at_ms` as
/// `expires_at`, and a type check pause's `until_ms` as `until`.
fn with_times(data: &Value) -> Value {
    let Value::Object(fields) = data else {
        return data.clone();
    };
    let mut shown = Map::new();
    for (key, value) in fields {
        match (key.strip_suffix("_ms"), value.as_u64()) {
            // `until_ms`: when a type check pause was to end (A-7 of the
            // delta read of #251, the ruling 8043458653).
            (Some(name), Some(ms)) if matches!(name, "at" | "expires_at" | "until") => {
                shown.insert(name.to_owned(), json!(rfc3339(ms)));
            }
            // A run grant has no expiry: it ends with its run (APP-004).
            (Some(name), None) if matches!(name, "at" | "expires_at") && value.is_null() => {
                shown.insert(name.to_owned(), Value::Null);
            }
            _ => {
                shown.insert(key.clone(), value.clone());
            }
        }
    }
    Value::Object(shown)
}

/// A call entry as a call. One refused before the gate (`status:
/// rejected`) has no decision, and its end is the refusal.
fn call_view(seq: u64, data: &Value) -> CallView {
    let redacted = data["redacted"].as_bool().unwrap_or(false);
    let args_key =
        if data.get("args_mac").is_some() || (redacted && data.get("args_hash").is_none()) {
            ("args_mac", data["args_mac"].clone())
        } else {
            ("args_hash", data["args_hash"].clone())
        };
    let rejected = data["status"] == "rejected";
    CallView {
        seq,
        tool: text(&data["tool"]).unwrap_or_default(),
        caller: text(&data["caller"]),
        arguments: data.get("arguments").cloned().unwrap_or(Value::Null),
        redacted,
        args_key,
        decision: None,
        result: rejected.then(|| ResultView {
            status: "rejected".to_owned(),
            size: None,
            hash_key: ("result_hash", Value::Null),
            duration_ms: None,
            at: data["at_ms"].as_u64().and_then(rfc3339),
            error_code: text(&data["code"]),
            cause: None,
            replayed: 0,
            truncated: None,
            too_deep: None,
        }),
    }
}

/// A result entry as a call's end.
fn result_view(data: &Value) -> ResultView {
    let hash_key = if data.get("result_mac").is_some() || data["redacted"] == true {
        ("result_mac", data["result_mac"].clone())
    } else {
        ("result_hash", data["result_hash"].clone())
    };
    ResultView {
        status: text(&data["status"]).unwrap_or_default(),
        size: data["size"].as_u64(),
        hash_key,
        duration_ms: data["duration_ms"].as_u64(),
        at: data["at_ms"].as_u64().and_then(rfc3339),
        error_code: text(&data["error_code"]),
        // Only a cause callgate names (fix 7 of the read of #480 at
        // `449a10ae`): a journal written elsewhere may hold any text.
        cause: text(&data["cause"])
            .filter(|cause| callgate_journal::SERVER_UNAVAILABLE_CAUSES.contains(&cause.as_str())),
        replayed: 0,
        truncated: data.get("truncated").filter(|t| t.is_object()).cloned(),
        too_deep: too_deep(&data["too_deep"]),
    }
}

/// A result entry's `too_deep` (#788), its two numbers only: a journal
/// written elsewhere may hold anything there.
fn too_deep(data: &Value) -> Option<Value> {
    let depth = data["depth"].as_u64()?;
    let limit = data["limit"].as_u64()?;
    Some(json!({"depth": depth, "limit": limit}))
}

/// A decision's `budgets` as `runs show` gives them (cli.md): each
/// `resets_at_ms` as `resets_at` in RFC 3339 UTC (GAT-007).
fn budgets_view(budgets: &Value) -> Option<Value> {
    let entries = budgets.as_array()?;
    Some(Value::Array(
        entries
            .iter()
            .map(|entry| {
                let mut entry = entry.clone();
                if let Some(object) = entry.as_object_mut()
                    && let Some(ms) = object.remove("resets_at_ms").and_then(|v| v.as_i64())
                {
                    object.insert("resets_at".into(), json!(crate::clock::rfc3339_ms(ms)));
                }
                entry
            })
            .collect(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ruling 1 of the architect's read of #396 at `e838de3c`: `runs show`
    /// of a run its claimer gave back (`taken = 1`, lease 0) says `waiting`,
    /// with the run's state `suspended`, read from its row, at once and
    /// after its wall time plus 30 s. Its states stay the journal's, the
    /// claimer's `running` included.
    #[tokio::test]
    async fn app_006_runs_show_reads_a_given_back_run_as_suspended() {
        use callgate_journal::{
            Claim, Journal, JournalConfig, RunRecord, RunStateKind, SqliteStore, SuspendedRow,
            SuspendedStore as _,
        };
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let store = std::sync::Arc::new(SqliteStore::open(&path).await.expect("store"));
        let journal = Journal::new(store.clone(), JournalConfig::default());
        let run_id = "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8";
        journal
            .run_started(RunRecord::new(run_id, "python").wall_ms(1_000))
            .await;
        journal.run_state(run_id, RunStateKind::Suspended).await;
        store
            .put_suspended(&SuspendedRow {
                run_id: run_id.to_owned(),
                user: "local".to_owned(),
                approval_id: "apr_1".to_owned(),
                sequence: 1,
                taken: false,
                wall_ms: 61_000,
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
        let now = crate::clock::now_ms(crate::clock::from_env().as_ref());
        let taken = store
            .take_suspended(
                run_id,
                "apr_1",
                &Claim {
                    claimer: "srv_a".to_owned(),
                    now_ms: now,
                    ..Default::default()
                },
            )
            .await
            .expect("take")
            .expect("taken");
        journal.run_state(run_id, RunStateKind::Running).await;
        assert!(store.end_lease(run_id, &taken.held()).await.expect("ended"));
        journal.flush().await.expect("flush");
        let reader = callgate_journal::JournalReader::open(&path)
            .await
            .expect("reader");
        for at in [now, now + 1_000 + 30_000 + 1, taken.lease_until_ms] {
            let detail = show(&reader, run_id, at).await.expect("show").expect("run");
            assert_eq!(detail.summary.status, Status::Waiting, "at {at}");
            assert_eq!(detail.state, "suspended", "at {at}");
            let states: Vec<&Value> = detail.states.iter().map(|s| &s["state"]).collect();
            assert_eq!(states, [&json!("suspended"), &json!("running")], "at {at}");
        }
    }

    #[test]
    fn jrn_002_short_ids_tell_every_run_apart() {
        let a = "run_01AAAAAAAAAAAAAAAAAAAAAAAA";
        let b = "run_01AAAAAAAAAAAAAAAAAAAAAAAB";
        let z = "run_01ZZZZZZZZZZZZZZZZZZZZZZZZ";
        assert_eq!(
            short_chars(a, None, Some(b)),
            a.len(),
            "differs only at the end"
        );
        assert_eq!(short_chars(b, Some(a), Some(z)), b.len());
        assert_eq!(
            short_chars(z, Some(b), None),
            SHORT_ID_CHARS,
            "at least 16 characters"
        );
        assert_eq!(short_chars("run_short", None, None), "run_short".len());
    }

    #[test]
    fn jrn_002_times_are_rfc_3339_in_utc_to_the_millisecond() {
        assert_eq!(
            rfc3339(1_793_662_801_123).as_deref(),
            Some("2026-11-02T23:40:01.123Z")
        );
        assert_eq!(rfc3339(0).as_deref(), Some("1970-01-01T00:00:00.000Z"));
        assert_eq!(
            parse_time("2026-11-02T23:40:01.123Z"),
            Some(1_793_662_801_123)
        );
        assert_eq!(
            parse_time("2026-11-03T01:40:01.123+02:00"),
            Some(1_793_662_801_123)
        );
        for bad in [
            "2026-11-02",
            "2026-11-02T23:40:01",
            "1h",
            "",
            "1969-12-31T23:59:59Z",
        ] {
            assert_eq!(parse_time(bad), None, "{bad}");
        }
    }

    #[test]
    fn jrn_002_every_status_the_journal_reports_parses() {
        for status in Status::ALL {
            assert_eq!(Status::parse(status.as_str()), Some(*status));
        }
        assert_eq!(Status::parse("done"), None);
    }

    fn summary(status: Status) -> Summary {
        Summary {
            id: "run_X".into(),
            started_ms: Some(1000),
            client: None,
            conversation_id: None,
            mode: Some("code".into()),
            status,
            calls: 3,
            denials: 1,
            duration_ms: Some(500),
        }
    }

    fn entry(index: u64, kind: EntryKind, data: Value) -> Entry {
        Entry {
            run_id: "run_X".into(),
            index,
            kind,
            data,
            prev_hash: None,
            hash: String::new(),
        }
    }

    /// JRN-004: `replayed` records count on their call's result, and a call
    /// a resume found sent with no recorded result shows status `unknown`
    /// with `unknown_outcome` (cli.md, "Phase 2 adds").
    #[test]
    fn jrn_004_a_run_shows_served_calls_and_unknown_outcomes() {
        let call = |index, seq| {
            entry(
                index,
                EntryKind::Call,
                json!({"sequence": seq, "tool": "a.b", "caller": "code",
                "arguments": {}, "args_hash": "ah", "at_ms": 1001}),
            )
        };
        let entries = [
            entry(
                0,
                EntryKind::RunStarted,
                json!({"mode": "code", "at_ms": 1000}),
            ),
            call(1, 1),
            entry(
                2,
                EntryKind::Result,
                json!({"sequence": 1, "status": "ok", "size": 2,
                "result_hash": "rh", "duration_ms": 4, "at_ms": 1002}),
            ),
            call(3, 2),
            entry(
                4,
                EntryKind::Replayed,
                json!({"sequence": 1, "idempotency_key": "k", "result_hash": "rh",
                "at_ms": 2000}),
            ),
            entry(
                5,
                EntryKind::Result,
                json!({"sequence": 2, "status": "unknown", "error_code": "unknown_outcome",
                "at_ms": 2001}),
            ),
        ];
        let json = detail(summary(Status::Error), &entries, 0).json();
        let calls = json["calls"].as_array().expect("calls");
        assert_eq!(calls[0]["result"]["replayed"], 1);
        assert_eq!(calls[1]["result"]["status"], "unknown");
        assert_eq!(calls[1]["result"]["error_code"], "unknown_outcome");
        assert_eq!(calls[1]["result"]["replayed"], 0);
        assert_eq!(calls[1]["result"]["size"], Value::Null);
    }

    /// JRN-002 (#473): `runs show --json` gives each call's result the time
    /// the journal recorded it, its entry's `at_ms` as `at` in RFC 3339 with
    /// milliseconds, the form approvals and grants have theirs in. It is the
    /// result's own time: a later replay of it does not move it. A call
    /// with no result has no time. The bench takes a call's interval as
    /// `[at - duration_ms, at]`.
    #[test]
    fn jrn_002_runs_show_json_gives_each_result_its_time_as_at() {
        let call = |index, seq| {
            entry(
                index,
                EntryKind::Call,
                json!({"sequence": seq, "tool": "a.b", "caller": "code",
                "arguments": {}, "args_hash": "ah", "at_ms": 1_798_113_600_000_u64}),
            )
        };
        let entries = [
            entry(
                0,
                EntryKind::RunStarted,
                json!({"mode": "code", "at_ms": 1_798_113_600_000_u64}),
            ),
            call(1, 1),
            call(2, 2),
            entry(
                3,
                EntryKind::Result,
                json!({"sequence": 1, "status": "ok", "size": 2, "result_hash": "rh",
                "duration_ms": 300, "at_ms": 1_798_113_600_305_u64}),
            ),
            entry(
                4,
                EntryKind::Result,
                json!({"sequence": 2, "status": "ok", "size": 2, "result_hash": "rh",
                "duration_ms": 300, "at_ms": 1_798_113_600_310_u64}),
            ),
            entry(
                5,
                EntryKind::Replayed,
                json!({"sequence": 1, "idempotency_key": "k", "result_hash": "rh",
                "at_ms": 1_798_113_660_000_u64}),
            ),
            call(6, 3),
            entry(
                7,
                EntryKind::Result,
                json!({"sequence": 3, "status": "unknown", "error_code": "unknown_outcome",
                "at_ms": 1_798_113_661_007_u64}),
            ),
            call(8, 4),
        ];
        let json = detail(summary(Status::Error), &entries, 0).json();
        let calls = json["calls"].as_array().expect("calls");
        assert_eq!(calls.len(), 4, "{json:#}");
        assert_eq!(calls[0]["result"]["at"], "2026-12-24T12:00:00.305Z");
        assert_eq!(calls[0]["result"]["duration_ms"], 300);
        assert_eq!(calls[0]["result"]["replayed"], 1);
        assert_eq!(calls[1]["result"]["at"], "2026-12-24T12:00:00.310Z");
        assert_eq!(calls[2]["result"]["at"], "2026-12-24T12:01:01.007Z");
        assert_eq!(calls[2]["result"]["duration_ms"], Value::Null);
        assert_eq!(calls[3]["result"], Value::Null);
    }

    /// Fix 7 of the architect's read of #480 at `449a10ae`: a result's
    /// `cause` is shown only when it is one callgate names
    /// ([`callgate_journal::SERVER_UNAVAILABLE_CAUSES`]); any other text in
    /// the entry (a journal file written elsewhere) shows as no cause.
    #[test]
    fn jrn_002_runs_show_json_shows_no_cause_callgate_does_not_name() {
        let entries = [
            entry(
                0,
                EntryKind::RunStarted,
                json!({"mode": "code", "at_ms": 1_798_113_600_000_u64}),
            ),
            entry(
                1,
                EntryKind::Call,
                json!({"sequence": 1, "tool": "a.b", "caller": "code",
                "arguments": {}, "args_hash": "ah", "at_ms": 1_798_113_600_000_u64}),
            ),
            entry(
                2,
                EntryKind::Result,
                json!({"sequence": 1, "status": "failed", "error_code": "server_unavailable",
                "cause": "the server said so", "at_ms": 1_798_113_600_001_u64}),
            ),
        ];
        let json = detail(summary(Status::Error), &entries, 0).json();
        let result = &json["calls"][0]["result"];
        assert_eq!(result["error_code"], "server_unavailable", "{json:#}");
        assert_eq!(result["cause"], Value::Null, "{json:#}");
    }

    /// #445 follow-up (item 2; the architect's answer 8039576742): each
    /// result gives the `cause` its entry holds, the reason callgate names
    /// for a `server_unavailable` (`stopping`: nothing was sent), and null
    /// when the entry has none. A call refused before the gate has no result
    /// entry, so no cause.
    #[test]
    fn jrn_002_runs_show_json_gives_each_result_its_cause() {
        let call = |index, seq| {
            entry(
                index,
                EntryKind::Call,
                json!({"sequence": seq, "tool": "a.b", "caller": "code",
                "arguments": {}, "args_hash": "ah", "at_ms": 1_798_113_600_000_u64}),
            )
        };
        let entries = [
            entry(
                0,
                EntryKind::RunStarted,
                json!({"mode": "code", "at_ms": 1_798_113_600_000_u64}),
            ),
            call(1, 1),
            entry(
                2,
                EntryKind::Result,
                json!({"sequence": 1, "status": "failed", "error_code": "server_unavailable",
                "cause": "stopping", "at_ms": 1_798_113_600_001_u64}),
            ),
            call(3, 2),
            entry(
                4,
                EntryKind::Result,
                json!({"sequence": 2, "status": "failed", "error_code": "server_unavailable",
                "at_ms": 1_798_113_600_002_u64}),
            ),
            call(5, 3),
            entry(
                6,
                EntryKind::Result,
                json!({"sequence": 3, "status": "ok", "size": 2, "result_hash": "rh",
                "duration_ms": 1, "at_ms": 1_798_113_600_004_u64}),
            ),
            entry(
                7,
                EntryKind::Call,
                json!({"sequence": 4, "tool": "a.c", "caller": "code", "arguments": {},
                "args_hash": "ah", "status": "rejected", "code": "unknown_tool",
                "at_ms": 1_798_113_600_005_u64}),
            ),
        ];
        let json = detail(summary(Status::Error), &entries, 0).json();
        let calls = json["calls"].as_array().expect("calls");
        assert_eq!(calls.len(), 4, "{json:#}");
        assert_eq!(calls[0]["result"]["cause"], "stopping", "{json:#}");
        assert_eq!(calls[0]["result"]["error_code"], "server_unavailable");
        for (index, call) in calls.iter().enumerate().skip(1) {
            let result = call["result"].as_object().expect("a result");
            assert_eq!(
                result.get("cause"),
                Some(&Value::Null),
                "call {index}: {call}"
            );
        }
    }

    /// #528 (the architect's ruling 8082030586): a call's decision keeps
    /// everything its last entry records about who or what decided it, and
    /// `asked` is the last ask before that entry, whatever came between,
    /// with the ask's own `plan`. A call whose last entry is an ask shows
    /// that ask, its `plan` with it, and no `asked`.
    #[test]
    fn jrn_002_a_decision_keeps_its_deciders_and_the_last_ask_before_it() {
        let call = |index, seq, tool: &str| {
            entry(
                index,
                EntryKind::Call,
                json!({"sequence": seq, "tool": tool, "caller": "code",
                "arguments": {}, "args_hash": "ah", "at_ms": 1001}),
            )
        };
        let decided = |index, seq, id: &str, more: Value| {
            let mut data = json!({"sequence": seq, "decision_id": id, "verdict": "ask",
                "code": null, "rules": ["refunds"], "policy_hash": "ph", "at_ms": 1002});
            for (key, value) in more.as_object().expect("an object") {
                data[key] = value.clone();
            }
            entry(index, EntryKind::Decision, data)
        };
        let plan = |state: &str| json!({"approval_id": "apr_P", "state": state});
        let entries = [
            // Two asks, then an approval: `asked` is the second ask.
            call(1, 1, "svc.refund"),
            decided(2, 1, "dec_1", json!({"plan": plan("expired")})),
            decided(
                3,
                1,
                "dec_2",
                json!({"rules": ["second"], "plan": plan("unbound")}),
            ),
            decided(
                4,
                1,
                "dec_3",
                json!({"verdict": "allow", "allowed_by": "approval", "approval_id": "apr_2"}),
            ),
            // Still waiting: the ask, with its plan, and no `asked`.
            call(5, 2, "svc.refund"),
            decided(6, 2, "dec_4", json!({"plan": plan("unbound")})),
            // Denied by its request: the request's id, no `allowed_by`.
            call(7, 3, "svc.refund"),
            decided(8, 3, "dec_5", json!({})),
            decided(
                9,
                3,
                "dec_6",
                json!({"verdict": "deny", "code": "approval_denied", "approval_id": "apr_3"}),
            ),
            // An ask, its approval, then a decision again (a resume): the
            // ask is still the one the call answered.
            call(10, 4, "svc.refund"),
            decided(11, 4, "dec_7", json!({})),
            decided(
                12,
                4,
                "dec_8",
                json!({"verdict": "allow", "allowed_by": "approval", "approval_id": "apr_4"}),
            ),
            decided(
                13,
                4,
                "dec_9",
                json!({"verdict": "allow", "allowed_by": "grant", "grant_id": "grt_1"}),
            ),
            // Allowed by rule, never asked.
            call(14, 5, "svc.ping"),
            decided(
                15,
                5,
                "dec_10",
                json!({"verdict": "allow", "rules": ["ping"], "allowed_by": "rule"}),
            ),
        ];
        let json = detail(summary(Status::Ok), &entries, 0).json();
        let calls = json["calls"].as_array().expect("calls");
        let decision = |n: usize| &calls[n]["decision"];
        let absent = |n: usize, keys: &[&str]| {
            for key in keys {
                assert!(decision(n).get(*key).is_none(), "{key} on {}", decision(n));
            }
        };

        assert_eq!(decision(0)["verdict"], "allow");
        assert_eq!(decision(0)["allowed_by"], "approval");
        assert_eq!(decision(0)["approval_id"], "apr_2");
        assert_eq!(
            decision(0)["asked"],
            json!({"decision_id": "dec_2", "rules": ["second"], "code": null,
                "plan": {"approval_id": "apr_P", "state": "unbound"}}),
            "the last ask, with its own plan"
        );
        absent(0, &["grant_id", "plan", "decision_id"]);

        assert_eq!(decision(1)["verdict"], "ask");
        assert_eq!(
            decision(1)["plan"],
            json!({"approval_id": "apr_P", "state": "unbound"})
        );
        absent(1, &["asked", "allowed_by", "approval_id", "grant_id"]);

        assert_eq!(decision(2)["verdict"], "deny");
        assert_eq!(decision(2)["code"], "approval_denied");
        assert_eq!(decision(2)["approval_id"], "apr_3");
        assert_eq!(decision(2)["asked"]["decision_id"], "dec_5");
        absent(2, &["allowed_by", "grant_id", "plan"]);

        assert_eq!(decision(3)["allowed_by"], "grant");
        assert_eq!(decision(3)["grant_id"], "grt_1");
        assert_eq!(decision(3)["asked"]["decision_id"], "dec_7");
        absent(3, &["approval_id", "plan"]);

        assert_eq!(decision(4)["allowed_by"], "rule");
        absent(4, &["asked", "approval_id", "grant_id", "plan"]);
    }

    #[test]
    fn jrn_002_a_run_in_full_pairs_calls_decisions_and_results() {
        let entries = [
            entry(
                0,
                EntryKind::RunStarted,
                json!({"language": "python", "mode": "code",
                "tier": 0, "script": "s", "script_hash": "h", "at_ms": 1000}),
            ),
            entry(
                1,
                EntryKind::Call,
                json!({"sequence": 1, "tool": "a.b", "caller": "code",
                "arguments": {"x": 1}, "args_hash": "ah", "at_ms": 1001}),
            ),
            entry(
                2,
                EntryKind::Decision,
                json!({"sequence": 1, "tool": "a.b", "verdict": "allow",
                "code": null, "rules": ["r"], "policy_hash": "ph", "at_ms": 1002}),
            ),
            entry(
                3,
                EntryKind::Call,
                json!({"sequence": 2, "tool": "a.c", "caller": "code",
                "arguments": {"t": "[REDACTED:x]"}, "redacted": true, "args_mac": "am",
                "at_ms": 1003}),
            ),
            entry(
                4,
                EntryKind::Result,
                json!({"sequence": 1, "status": "failed", "size": 9,
                "result_hash": "rh", "duration_ms": 4, "error_code": "timeout", "at_ms": 1004}),
            ),
            // No sequence: it decides the earliest undecided call of its tool.
            entry(
                5,
                EntryKind::Decision,
                json!({"tool": "a.c", "verdict": "deny",
                "code": "denied_by_rule", "rules": ["no"], "policy_hash": "ph", "at_ms": 1005}),
            ),
            entry(
                6,
                EntryKind::Call,
                json!({"sequence": 3, "tool": "nope", "caller": "code",
                "status": "rejected", "code": "unknown_tool", "args_hash": "zz", "at_ms": 1006}),
            ),
            entry(
                7,
                EntryKind::RunFinished,
                json!({"state": "done", "output_size": 77,
                "output": "printed\n", "at_ms": 1500}),
            ),
        ];
        let detail = detail(summary(Status::Ok), &entries, 0);
        assert_eq!(detail.tier, Some(0));
        let json = detail.json();
        assert_eq!(json["run"]["script"], "s", "the script, redacted (#131)");
        assert!(json.get("skipped_entries").is_none());
        assert!(json["run"].get("script_truncated").is_none());
        let calls = json["calls"].as_array().expect("calls");
        assert_eq!(calls[0]["decision"]["rules"], json!(["r"]));
        assert_eq!(calls[0]["result"]["error_code"], "timeout");
        assert_eq!(calls[0]["result"]["result_hash"], "rh");
        assert_eq!(calls[1]["args_mac"], "am");
        assert!(calls[1].get("args_hash").is_none());
        assert_eq!(calls[1]["decision"]["verdict"], "deny");
        assert_eq!(calls[1]["result"], Value::Null, "denied: no result");
        assert_eq!(calls[2]["decision"], Value::Null, "refused before the gate");
        assert_eq!(calls[2]["result"]["status"], "rejected");
        assert_eq!(calls[2]["result"]["error_code"], "unknown_tool");
        assert_eq!(
            calls[2]["result"]["at"], "1970-01-01T00:00:01.006Z",
            "a call refused before the gate has its time too (#445)"
        );
        assert_eq!(json["output"], "printed\n");
        assert_eq!(json["run"]["output_size"], 77);
        assert_eq!(json["run"]["started_at"], "1970-01-01T00:00:01.000Z");
        assert!(json["run"].get("reason").is_none(), "not rejected");

        assert!(json.get("approvals").is_none(), "no approval, no field");

        // APP-003: a run's approval records, its times as RFC 3339.
        let asked = [
            entry(
                0,
                EntryKind::RunStarted,
                json!({"mode": "code", "at_ms": 1000}),
            ),
            entry(
                1,
                EntryKind::Approval,
                json!({"approval_id": "apr_1", "kind": "call", "items": [{"item": 1}],
                "response": "approved", "approver": "local", "channel": "terminal",
                "latency_ms": 900, "expires_at_ms": 601_000, "at_ms": 1900}),
            ),
            entry(
                2,
                EntryKind::ApprovalInvalid,
                json!({"approval_id": "apr_1", "reason": "already_used", "at_ms": 2000}),
            ),
        ];
        let json = super::detail(summary(Status::Ok), &asked, 0).json();
        assert_eq!(json["approvals"][0]["response"], "approved");
        assert_eq!(json["approvals"][0]["at"], "1970-01-01T00:00:01.900Z");
        assert_eq!(
            json["approvals"][0]["expires_at"],
            "1970-01-01T00:10:01.000Z"
        );
        assert!(json["approvals"][0].get("at_ms").is_none());
        assert_eq!(json["approvals_invalid"][0]["reason"], "already_used");
        assert_eq!(
            json["approvals_invalid"][0]["at"],
            "1970-01-01T00:00:02.000Z"
        );

        // A rejected run says why it is an error.
        let rejected = [
            entry(
                0,
                EntryKind::RunStarted,
                json!({"mode": "direct", "at_ms": 1000}),
            ),
            entry(
                1,
                EntryKind::Call,
                json!({"sequence": 1, "tool": "svc.nope",
                "caller": "direct", "status": "rejected", "code": "unknown_tool",
                "args_hash": "zz", "at_ms": 1001}),
            ),
            entry(
                2,
                EntryKind::RunFinished,
                json!({"state": "rejected", "at_ms": 1002}),
            ),
        ];
        let json = super::detail(summary(Status::Error), &rejected, 0).json();
        assert_eq!(json["run"]["status"], "error");
        assert_eq!(json["run"]["reason"], "rejected");
        assert_eq!(json["run"]["code"], "unknown_tool");

        // A script cut at 1 MiB, and entries of kinds this build lacks.
        let cut = [entry(
            0,
            EntryKind::RunStarted,
            json!({"mode": "code", "script": "x", "script_truncated": true,
                   "script_bytes": 2_000_000, "at_ms": 1000}),
        )];
        let json = super::detail(summary(Status::Ok), &cut, 2).json();
        assert_eq!(json["run"]["script_truncated"], true);
        assert_eq!(json["run"]["script_bytes"], 2_000_000);
        assert_eq!(json["skipped_entries"], 2);
    }

    #[test]
    fn exe_003_runs_show_json_names_each_limit_that_stops_a_run() {
        // #409: `run.limit` is the limit `run_finished` recorded, the value
        // the text view shows as ` (limit: …)`, for every limit the journal
        // can record. A run no limit stopped has no `limit`, as a run that
        // was not rejected has no `reason`.
        let ended = |finished: Value| {
            [
                entry(
                    0,
                    EntryKind::RunStarted,
                    json!({"language": "python", "mode": "code", "at_ms": 1000}),
                ),
                entry(1, EntryKind::RunFinished, finished),
            ]
        };
        let mut wrong = Vec::new();
        for kind in callgate_proto::LimitKind::ALL {
            let name = kind.as_str();
            let entries = ended(json!({"state": "failed", "failure": "limit",
                                       "limit": name, "output_size": 10, "at_ms": 1500}));
            let shown = detail(summary(Status::Error), &entries, 0);
            assert_eq!(shown.limit.as_deref(), Some(name), "the text view's value");
            let json = shown.json();
            if json["run"]["limit"] != name {
                wrong.push(format!("{name}: {}", json["run"]));
            }
        }
        assert!(
            wrong.is_empty(),
            "run.limit is not the recorded limit:\n{}",
            wrong.join("\n")
        );
        for finished in [
            json!({"state": "done", "output_size": 3, "at_ms": 1500}),
            json!({"state": "failed", "failure": "runtime", "output_size": 3, "at_ms": 1500}),
        ] {
            let json = detail(summary(Status::Error), &ended(finished.clone()), 0).json();
            assert!(
                json["run"].get("limit").is_none(),
                "no limit stopped {finished}: {}",
                json["run"]
            );
        }
        // A run that has not ended has no limit either.
        let started = [entry(
            0,
            EntryKind::RunStarted,
            json!({"mode": "code", "at_ms": 1000}),
        )];
        let json = detail(summary(Status::Running), &started, 0).json();
        assert!(json["run"].get("limit").is_none(), "{}", json["run"]);
    }
}
