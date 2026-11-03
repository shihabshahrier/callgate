//! `callgate runs` (JRN-002): the journal's runs, listed and shown. The
//! journal is opened read-only ([`JournalReader`]), so this works while
//! `callgate serve` writes it. What it returns is what the journal holds,
//! already redacted (CRD-003): no secret value is resolved or printed. The
//! JSON documents are the ones docs/reference/cli.md specifies, with no
//! other field.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::Path;

use callgate_journal::{Entry, EntryKind, JournalReader, RunRow, StoreError};
use serde_json::{Map, Value, json};

pub use callgate_journal::JournalReader as Reader;

/// Shortest run id prefix the text view shows.
pub const SHORT_ID_CHARS: usize = 16;

/// Shortest prefix `runs show` takes.
pub const MIN_PREFIX_CHARS: usize = 6;

/// Most matches an ambiguous prefix names.
pub const MAX_MATCHES: usize = 20;

/// The wall-time limit of a run that recorded none: the default `wall_ms`.
pub const DEFAULT_WALL_MS: u64 = 30_000;

/// How long past its wall-time limit a run that has not ended still counts
/// as `running` (decision on #131).
pub const GRACE_MS: u64 = 60_000;

/// The journal could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunsError(String);

impl fmt::Display for RunsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RunsError {}

impl From<StoreError> for RunsError {
    fn from(error: StoreError) -> Self {
        Self(error.to_string())
    }
}

/// Opens the journal at `path` read-only. A journal that does not exist is
/// an error, and is not created.
pub async fn open(path: &Path) -> Result<JournalReader, RunsError> {
    if !path.exists() {
        return Err(RunsError(format!(
            "there is no journal at {}",
            path.display()
        )));
    }
    JournalReader::open(path).await.map_err(|error| {
        RunsError(format!(
            "cannot read the journal {}: {error}",
            path.display()
        ))
    })
}

/// A run's status (cli.md, `callgate runs list`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Status {
    /// It finished.
    Ok,
    /// It failed, or its only call was refused before the gate.
    Error,
    /// The gate denied it (a direct or passthrough call).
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
    ];

    /// `ok`, `error`, `denied`, `waiting`, `running` or `abandoned`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Error => "error",
            Self::Denied => "denied",
            Self::Waiting => "waiting",
            Self::Running => "running",
            Self::Abandoned => "abandoned",
        }
    }

    /// The status `name` names, if any.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|s| s.as_str() == name)
    }

    /// The status of a run that `started` and ended as `finished` says, or
    /// has not ended by `now_ms`.
    fn of(started: Option<&Value>, finished: Option<&Value>, now_ms: u64) -> Self {
        let Some(finished) = finished else {
            let Some(at) = started.and_then(|s| s["at_ms"].as_u64()) else {
                return Self::Running;
            };
            let wall = started
                .and_then(|s| s["wall_ms"].as_u64())
                .unwrap_or(DEFAULT_WALL_MS);
            let deadline = at.saturating_add(wall).saturating_add(GRACE_MS);
            return if now_ms > deadline {
                Self::Abandoned
            } else {
                Self::Running
            };
        };
        match finished["state"].as_str() {
            Some("done") => Self::Ok,
            Some("denied") => Self::Denied,
            // `failed`, `rejected`, and any state a later journal adds.
            _ => Self::Error,
        }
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
    fn new(row: &RunRow, now_ms: u64) -> Self {
        let started = row.started.as_ref();
        let text = |key: &str| started.and_then(|s| s[key].as_str()).map(str::to_owned);
        let started_ms = started.and_then(|s| s["at_ms"].as_u64());
        let ended_ms = row.finished.as_ref().and_then(|f| f["at_ms"].as_u64());
        Self {
            id: row.run_id.clone(),
            started_ms,
            client: text("client"),
            conversation_id: text("conversation_id"),
            mode: text("mode"),
            status: Status::of(started, row.finished.as_ref(), now_ms),
            calls: row.calls,
            denials: row.denials,
            duration_ms: ended_ms
                .zip(started_ms)
                .map(|(end, start)| end.saturating_sub(start)),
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
    pub limit: usize,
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
/// `now_ms`.
pub async fn list(
    reader: &JournalReader,
    filter: &Filter,
    now_ms: u64,
) -> Result<Vec<Listed>, RunsError> {
    let rows = reader.runs().await?;
    let ids: Vec<&str> = rows.iter().map(|row| row.run_id.as_str()).collect();
    let short = short_ids(&ids);
    let mut runs: Vec<Summary> = rows
        .iter()
        .map(|row| Summary::new(row, now_ms))
        .filter(|run| {
            filter
                .since_ms
                .is_none_or(|since| run.started_ms.is_some_and(|at| at >= since))
                && filter.status.is_none_or(|status| run.status == status)
        })
        .collect();
    // Newest first; ids start with their time, so they break ties in order.
    runs.sort_by(|a, b| b.started_ms.cmp(&a.started_ms).then(b.id.cmp(&a.id)));
    runs.truncate(filter.limit);
    let chars = runs
        .iter()
        .filter_map(|run| short.get(run.id.as_str()))
        .copied()
        .max()
        .unwrap_or(SHORT_ID_CHARS);
    Ok(runs
        .into_iter()
        .map(|summary| Listed {
            short_id: summary.id.chars().take(chars).collect(),
            summary,
        })
        .collect())
}

/// For each id, the length in characters of its shortest prefix of at
/// least [`SHORT_ID_CHARS`] that no other id starts with (the whole id if
/// none is).
fn short_ids<'a>(ids: &[&'a str]) -> HashMap<&'a str, usize> {
    let mut sorted: Vec<&str> = ids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let common = |a: &str, b: &str| a.chars().zip(b.chars()).take_while(|(x, y)| x == y).count();
    let mut short = HashMap::with_capacity(sorted.len());
    for (i, id) in sorted.iter().enumerate() {
        let before = i.checked_sub(1).map_or(0, |j| common(sorted[j], id));
        let after = sorted.get(i + 1).map_or(0, |next| common(next, id));
        let chars = (before.max(after) + 1)
            .max(SHORT_ID_CHARS)
            .min(id.chars().count());
        short.insert(*id, chars);
    }
    short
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
    /// The SHA-256 of its script as journaled.
    pub script_hash: Option<String>,
    /// Its script, redacted.
    pub script: Option<String>,
    /// Bytes of the answer the client got.
    pub output_size: Option<u64>,
    /// What its script printed, as the client was shown it, redacted.
    pub output: Option<String>,
    /// The limit that stopped it (EXE-003).
    pub limit: Option<String>,
    /// For a run whose only call was refused before the gate, the
    /// refusal's code, such as `unknown_tool`.
    pub rejected: Option<String>,
    /// Its calls, by sequence.
    pub calls: Vec<CallView>,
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
    /// The labels it used (GAT-003).
    pub labels: Vec<String>,
    /// The hash of the policy that decided.
    pub policy_hash: Option<String>,
}

/// How a call ended.
#[derive(Debug, Clone, PartialEq)]
pub struct ResultView {
    /// `ok`, `tool_error`, `failed`, `abandoned` or `rejected`.
    pub status: String,
    /// Bytes of the result.
    pub size: Option<u64>,
    /// `result_hash`, or `result_mac` when redacted, and its value.
    pub hash_key: (&'static str, Value),
    /// How long it took.
    pub duration_ms: Option<u64>,
    /// The model-facing code of a call that did not succeed.
    pub error_code: Option<String>,
}

impl Detail {
    /// The run as `runs show --json` shows it.
    pub fn json(&self) -> Value {
        let mut run = self.summary.json();
        if let Value::Object(fields) = &mut run {
            fields.insert("language".into(), json!(self.language));
            fields.insert("tier".into(), json!(self.tier));
            fields.insert("script_hash".into(), json!(self.script_hash));
            fields.insert("output_size".into(), json!(self.output_size));
            // Decision on #131: why a rejected run is an `error`.
            if let Some(code) = &self.rejected {
                fields.insert("reason".into(), json!("rejected"));
                fields.insert("code".into(), json!(code));
            }
        }
        json!({
            "run": run,
            "calls": self.calls.iter().map(CallView::json).collect::<Vec<_>>(),
            "output": self.output,
        })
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
                json!({
                    "verdict": d.verdict,
                    "code": d.code,
                    "rules": d.rules,
                    "labels": d.labels,
                    "policy_hash": d.policy_hash,
                })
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
                result.insert("error_code".into(), json!(r.error_code));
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
    let entries = reader.entries(id).await?;
    if entries.is_empty() {
        return Ok(None);
    }
    Ok(Some(detail(id, &entries, now_ms)))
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

/// Run `id` from its `entries`, in index order, as of `now_ms`.
fn detail(id: &str, entries: &[Entry], now_ms: u64) -> Detail {
    let of = |kind: EntryKind| entries.iter().find(|e| e.kind == kind).map(|e| &e.data);
    let started = of(EntryKind::RunStarted);
    let finished = of(EntryKind::RunFinished);
    let mut calls: BTreeMap<u64, CallView> = BTreeMap::new();
    let mut denials = 0;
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
                let decision = DecisionView {
                    verdict: text(&data["verdict"]).unwrap_or_default(),
                    code: text(&data["code"]),
                    rules: strings(&data["rules"]),
                    labels: strings(&data["labels"]),
                    policy_hash: text(&data["policy_hash"]),
                };
                if decision.verdict != "allow" {
                    denials += 1;
                }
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
            EntryKind::RunStarted | EntryKind::RunFinished | EntryKind::ReadOutput => {}
        }
    }
    let row = RunRow {
        run_id: id.to_owned(),
        started: started.cloned(),
        finished: finished.cloned(),
        calls: u64::try_from(calls.len()).unwrap_or(u64::MAX),
        denials,
    };
    let rejected = (finished.and_then(|f| f["state"].as_str()) == Some("rejected")).then(|| {
        calls
            .values()
            .filter_map(|call| call.result.as_ref())
            .find(|result| result.status == "rejected")
            .and_then(|result| result.error_code.clone())
            .unwrap_or_else(|| "rejected".to_owned())
    });
    Detail {
        summary: Summary::new(&row, now_ms),
        rejected,
        language: started.and_then(|s| text(&s["language"])),
        tier: started.and_then(|s| s["tier"].as_u64()),
        script_hash: started.and_then(|s| text(&s["script_hash"])),
        script: started.and_then(|s| text(&s["script"])),
        output_size: finished.and_then(|f| f["output_size"].as_u64()),
        output: finished.and_then(|f| text(&f["output"])),
        limit: finished.and_then(|f| text(&f["limit"])),
        calls: calls.into_values().collect(),
    }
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
            error_code: text(&data["code"]),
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
        error_code: text(&data["error_code"]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jrn_002_short_ids_tell_every_run_apart() {
        let ids = [
            "run_01AAAAAAAAAAAAAAAAAAAAAAAA",
            "run_01AAAAAAAAAAAAAAAAAAAAAAAB",
            "run_01ZZZZZZZZZZZZZZZZZZZZZZZZ",
        ];
        let short = short_ids(&ids);
        assert_eq!(short[ids[0]], ids[0].len(), "differs only at the end");
        assert_eq!(short[ids[1]], ids[1].len());
        assert_eq!(short[ids[2]], SHORT_ID_CHARS, "at least 16 characters");
        assert_eq!(short_ids(&["run_short"])["run_short"], "run_short".len());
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
    fn jrn_002_statuses_follow_how_a_run_ended() {
        let started = json!({"at_ms": 1000});
        let ended = |state: &str| json!({"state": state, "at_ms": 2000});
        let of = |finished: &Value| Status::of(Some(&started), Some(finished), 2000);
        assert_eq!(of(&ended("done")), Status::Ok);
        assert_eq!(of(&ended("failed")), Status::Error);
        assert_eq!(of(&ended("rejected")), Status::Error);
        assert_eq!(of(&ended("denied")), Status::Denied);
        // Not ended: running until its wall time and a minute have passed.
        let limit = 1000 + DEFAULT_WALL_MS + GRACE_MS;
        assert_eq!(Status::of(Some(&started), None, limit), Status::Running);
        assert_eq!(
            Status::of(Some(&started), None, limit + 1),
            Status::Abandoned
        );
        // Its own wall time when it recorded one.
        let long = json!({"at_ms": 1000, "wall_ms": 600_000});
        assert_eq!(Status::of(Some(&long), None, limit + 1), Status::Running);
        assert_eq!(
            Status::of(Some(&long), None, 1000 + 600_000 + GRACE_MS + 1),
            Status::Abandoned
        );
        assert_eq!(Status::of(None, None, u64::MAX), Status::Running);
        for status in Status::ALL {
            assert_eq!(Status::parse(status.as_str()), Some(*status));
        }
        assert_eq!(Status::parse("done"), None);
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
        let detail = detail("run_X", &entries, 2000);
        assert_eq!(detail.summary.status, Status::Ok);
        assert_eq!((detail.summary.calls, detail.summary.denials), (3, 1));
        assert_eq!(detail.summary.duration_ms, Some(500));
        assert_eq!(detail.tier, Some(0));
        let json = detail.json();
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
        assert_eq!(json["output"], "printed\n");
        assert_eq!(json["run"]["output_size"], 77);
        assert_eq!(json["run"]["started_at"], "1970-01-01T00:00:01.000Z");
        assert!(json["run"].get("reason").is_none(), "not rejected");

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
        let json = super::detail("run_R", &rejected, 2000).json();
        assert_eq!(json["run"]["status"], "error");
        assert_eq!(json["run"]["reason"], "rejected");
        assert_eq!(json["run"]["code"], "unknown_tool");
    }
}
