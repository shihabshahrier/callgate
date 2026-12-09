//! `callgate replay <run>` (JRN-005; data.md, "Replay"; rulings on #222):
//! re-runs a recorded script in a fresh sandboxed worker, serves every call
//! from the run's recorded results, and compares the output with the
//! recording.
//!
//! - **What it runs (OQ1, item 1).** The script `run_started` kept, with the
//!   seed, `clock_ms` and limits it holds, and the stubs and names the run
//!   started with, from the run's stubs row in the result store, whose hash
//!   `run_started` holds. The config's catalog and limits now do not count.
//! - **How it is served (item 2).** Each call, and each
//!   `callgate.read_output`, is answered with the outcome recorded under its
//!   sequence, a recorded denial included: nothing is decided again, no
//!   server is started, and nothing is sent. A call the journal does not
//!   record at its sequence, by tool and arguments, stops the replay, which
//!   names it.
//! - **What it reads (item 3, criterion 5).** The journal, read-only, and
//!   the result store with the result key alone. It writes nothing.
//! - **What it compares (OQ3).** The output as the client was shown it (cut
//!   at the run's `output_kb`), and how many bytes the script printed in
//!   all.
//! - **What it refuses (criterion 4, OQ2, item 4).** A run that is no
//!   script run (`not_a_script_run`), a script the journal kept cut
//!   (`script_truncated`) or redacted (`script_redacted`), a run whose
//!   stubs or a call's outcome is not recorded (`results_missing`), and one
//!   whose rows do not open (`results_unreadable`).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use callgate_exec::{
    Executor, OutputRead, RunOutcome, RunRequest, Sandbox, ToolHost, ToolOutcome, WorkerPool,
};
use callgate_journal::{
    Entry, EntryKind, JournalConfig, JournalReader, ResultKey, STUBS_SEQUENCE, records_call,
    records_read, verify_chain,
};
use callgate_proto::Language;
use serde_json::{Map, Value, json};

use crate::recorded::outcome_of;
use crate::script::{ScriptLimits, show, stubs_hash, with_value};

/// The function a script reads its kept outputs with.
const READ_OUTPUT: &str = "callgate.read_output";

/// Why a run cannot be replayed (criterion 4): a CLI code, and what to say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// `not_a_script_run`, `script_truncated`, `script_redacted`,
    /// `results_missing`, `results_unreadable`, or `io_error`.
    pub code: &'static str,
    /// What is wrong, for people.
    pub message: String,
    /// What to do about it, when there is something.
    pub hint: Option<String>,
    /// The sequence the refusal is about, when it is about one.
    pub sequence: Option<u64>,
}

impl Refusal {
    /// A refusal with the CLI code `code`.
    pub fn coded(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(code, message)
    }

    /// An `io_error`: something callgate needs cannot be read.
    pub fn io(message: impl Into<String>) -> Self {
        Self::new("io_error", message)
    }

    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
            sequence: None,
        }
    }

    fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    fn sequence(mut self, sequence: u64) -> Self {
        self.sequence = Some(sequence);
        self
    }
}

/// A call the replay made that the record does not hold at its sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Divergence {
    /// The call's sequence.
    pub sequence: u64,
    /// `server.tool`, or `callgate.read_output`.
    pub tool: String,
    /// The SHA-256 of its arguments' canonical JSON, as the journal hashes
    /// them.
    pub args_hash: String,
    /// Whether the record holds a call to the same tool at this sequence
    /// whose arguments were redacted (L1 of the review of #277): they are
    /// bound by their MAC under the journal MAC key, which `replay` never
    /// loads, so it cannot tell whether the replay's call is the one
    /// recorded.
    pub redacted: bool,
}

/// What a replay gave, against the recording.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replayed {
    /// The run replayed.
    pub run_id: String,
    /// Whether the output as shown and its total size are the recording's,
    /// and every call was the recorded one.
    pub matched: bool,
    /// The output as the replay shows it.
    pub output: String,
    /// How many bytes the replay printed in all.
    pub output_bytes: u64,
    /// The output the recording showed, if it kept one.
    pub recorded_output: Option<String>,
    /// How many bytes the recording printed in all, if it kept that.
    pub recorded_bytes: Option<u64>,
    /// The call the record lacks, if the replay made one: it stopped there.
    pub divergence: Option<Divergence>,
}

/// Replays run `run_id` of the journal `reader` reads, opening its recorded
/// rows with `key`, in a worker started from `worker`.
pub async fn replay(
    reader: &JournalReader,
    run_id: &str,
    key: &ResultKey,
    worker: &Path,
) -> Result<Replayed, Refusal> {
    let unreadable_journal = |error: &dyn std::fmt::Display| {
        Refusal::new(
            "io_error",
            format!("cannot read the journal of run {run_id}: {error}"),
        )
    };
    let entries = reader
        .entries(run_id)
        .await
        .map_err(|error| unreadable_journal(&error))?
        .entries;
    // What is served is decided from these entries, so only an intact
    // chain is trusted, as for a resume (forward note 3 of #218).
    verify_chain(&entries).map_err(|error| {
        Refusal::new(
            "results_unreadable",
            format!("the journal of run {run_id} does not verify: {error}"),
        )
    })?;
    let started = entries
        .iter()
        .find(|entry| entry.kind == EntryKind::RunStarted)
        .ok_or_else(|| {
            Refusal::new(
                "io_error",
                format!("run {run_id} has no start in the journal"),
            )
        })?;
    let facts = Facts::of(run_id, &started.data)?;
    // The calls first, so `results_missing` names the first call with none.
    let (served, outcomes) = recorded(reader, run_id, key, &entries).await?;
    let stubs = stubs(reader, run_id, key, &facts).await?;
    let finished = entries
        .iter()
        .rev()
        .find(|entry| entry.kind == EntryKind::RunFinished);
    let recorded_output =
        finished.and_then(|entry| entry.data["output"].as_str().map(str::to_owned));
    let recorded_bytes = finished.and_then(|entry| entry.data["printed_bytes"].as_u64());

    let host = ReplayHost {
        run_id,
        served: &served,
        outcomes: &outcomes,
        config: JournalConfig::default(),
        divergence: Mutex::new(None),
    };
    let request = facts.limits.apply(
        RunRequest::new(run_id, Language::Python, &facts.script)
            .tools(stubs.stubs, stubs.names)
            .seed(facts.seed)
            .clock_ms(facts.clock_ms),
    );
    let pool = WorkerPool::start(Sandbox::new(worker), 1)
        .await
        .map_err(|error| {
            Refusal::new(
                "io_error",
                format!("the script sandbox could not start: {error}"),
            )
        })?;
    let outcome = pool.run(request, &host).await;
    let divergence = host
        .divergence
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    let printed = match outcome {
        Ok(RunOutcome::Done { output, value, .. }) => with_value(output, &value),
        Ok(RunOutcome::Failed { partial_output, .. }) => partial_output,
        // A call the record lacks stopped it (`divergence`).
        Ok(RunOutcome::Stopped { .. }) => String::new(),
        Ok(other) => {
            return Err(Refusal::new(
                "io_error",
                format!("the replay's worker ended in a way this build does not know: {other:?}"),
            ));
        }
        Err(error) => {
            return Err(Refusal::new(
                "io_error",
                format!("the replay's worker failed: {error}"),
            ));
        }
    };
    let shown = show(printed, facts.limits.output_bytes(), |_| None);
    let output_bytes = shown.truncated["total_bytes"]
        .as_u64()
        .unwrap_or(u64::try_from(shown.text.len()).unwrap_or(u64::MAX));
    let matched = divergence.is_none()
        && recorded_output.as_deref() == Some(shown.text.as_str())
        && recorded_bytes.is_none_or(|bytes| bytes == output_bytes);
    Ok(Replayed {
        run_id: run_id.to_owned(),
        matched,
        output: shown.text,
        output_bytes,
        recorded_output,
        recorded_bytes,
        divergence,
    })
}

/// The result key, `callgate.result-key`, read from the backend `settings`
/// names: the one secret a replay resolves (item 3 of the rulings on #222).
/// It is never created, since a replay writes nothing.
pub async fn result_key(settings: &crate::config::SecretsSettings) -> Result<ResultKey, Refusal> {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
    use callgate_secrets::ExposeSecret as _;

    let secret = callgate_journal::RESULT_KEY_SECRET;
    let backend = crate::secrets::open(settings).map_err(|error| {
        Refusal::new(
            "io_error",
            format!("cannot open the secrets backend for `{secret}`: {error}"),
        )
    })?;
    let name = crate::secrets::SecretName::parse(secret)
        .map_err(|error| Refusal::new("io_error", format!("secret `{secret}`: {error}")))?;
    let value = backend.store().get(&name, None).await.map_err(|error| {
        if error.code() == "secret_missing" {
            Refusal::new(
                "secret_missing",
                format!("`{secret}` is not in the secrets backend: {error}"),
            )
            .hint("a replay opens the recorded results with the key they were sealed under")
        } else {
            Refusal::new("io_error", format!("cannot read `{secret}`: {error}"))
        }
    })?;
    let text = value.expose_secret().trim();
    let bytes = STANDARD
        .decode(text)
        .or_else(|_| STANDARD_NO_PAD.decode(text))
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or_else(|| {
            Refusal::new(
                "results_unreadable",
                format!("`{secret}` is not a result key: it must be 32 bytes, base64"),
            )
        })?;
    Ok(ResultKey::new(bytes))
}

/// What `run_started` holds of a script run that a replay needs.
struct Facts {
    script: String,
    seed: u64,
    clock_ms: u64,
    stubs_hash: String,
    limits: ScriptLimits,
}

impl Facts {
    /// The facts of run `run_id`'s `run_started` (`data`), or why it cannot
    /// be replayed.
    fn of(run_id: &str, data: &Value) -> Result<Facts, Refusal> {
        // OQ2: a direct or passthrough call runs no script.
        let Some(script) = data["script"]
            .as_str()
            .filter(|_| !data["language"].is_null())
        else {
            return Err(Refusal::new(
                "not_a_script_run",
                format!("run {run_id} ran no script: it was a direct or passthrough call"),
            ));
        };
        if data["script_truncated"] == json!(true) {
            return Err(Refusal::new(
                "script_truncated",
                format!(
                    "the journal kept only the first 1 MiB of run {run_id}'s script, so the \
                     script that ran is not there to replay"
                ),
            ));
        }
        if data["script_redacted"] == json!(true) {
            return Err(Refusal::new(
                "script_redacted",
                format!(
                    "the journal kept run {run_id}'s script redacted (it held a secret's value), \
                     so the script that ran is not there to replay"
                ),
            ));
        }
        let missing = |field: &str| {
            Refusal::new(
                "results_missing",
                format!(
                    "run {run_id}'s start records no `{field}`: it was recorded before callgate \
                     kept what a replay needs"
                ),
            )
            .hint(RECORD_RESULTS_HINT)
        };
        let number = |field: &str| data[field].as_u64().ok_or_else(|| missing(field));
        let small = |field: &str| {
            number(field).and_then(|value| u32::try_from(value).map_err(|_| missing(field)))
        };
        let defaults = ScriptLimits::default();
        let limits = ScriptLimits {
            wall_ms: number("wall_ms")?,
            cpu_ms: number("cpu_ms")?,
            memory_mb: number("memory_mb")?,
            output_kb: number("output_kb")?,
            recursion: small("recursion")?,
            calls_per_run: small("calls_per_run")?,
            // Every result is served from the record, as the run got it.
            run_results_mb: defaults.run_results_mb,
        };
        Ok(Facts {
            script: script.to_owned(),
            seed: number("seed")?,
            clock_ms: number("clock_ms")?,
            stubs_hash: data["stubs_hash"]
                .as_str()
                .ok_or_else(|| missing("stubs_hash"))?
                .to_owned(),
            limits,
        })
    }
}

/// The hint of a `results_missing` refusal (item 4 of the rulings on #222).
const RECORD_RESULTS_HINT: &str = "results are recorded for a code-mode run when approvals are \
     in use, or for every one with `[journal] record_results = true`; replay a run recorded so";

/// The stubs and names run `run_id` started with.
struct Stubs {
    stubs: String,
    names: Vec<(String, String)>,
}

/// Run `run_id`'s stubs row, opened with `key` and checked against the
/// hash its start records.
async fn stubs(
    reader: &JournalReader,
    run_id: &str,
    key: &ResultKey,
    facts: &Facts,
) -> Result<Stubs, Refusal> {
    let row = reader
        .sealed_result(run_id, STUBS_SEQUENCE)
        .await
        .map_err(|error| {
            Refusal::new(
                "io_error",
                format!("cannot read run {run_id}'s recorded results: {error}"),
            )
        })?
        .ok_or_else(|| {
            Refusal::new(
                "results_missing",
                format!("run {run_id}'s stubs are not recorded"),
            )
            .hint(RECORD_RESULTS_HINT)
        })?;
    let unreadable = || {
        Refusal::new(
            "results_unreadable",
            format!(
                "run {run_id}'s recorded stubs do not open: changed, or sealed under another \
                 `callgate.result-key`"
            ),
        )
    };
    let bytes = key.open_stubs(run_id, &row).map_err(|_| unreadable())?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| unreadable())?;
    let stubs = value["stubs"].as_str().ok_or_else(unreadable)?.to_owned();
    let names: Vec<(String, String)> =
        serde_json::from_value(value["names"].clone()).map_err(|_| unreadable())?;
    if crate::script::hex(&stubs_hash(&stubs)) != facts.stubs_hash {
        return Err(unreadable());
    }
    Ok(Stubs { stubs, names })
}

/// Run `run_id`'s calls and reads by sequence, and the outcome recorded for
/// each, opened with `key`: `results_missing` names the first sequence
/// with none, and `results_unreadable` one that does not open (item 4).
async fn recorded<'e>(
    reader: &JournalReader,
    run_id: &str,
    key: &ResultKey,
    entries: &'e [Entry],
) -> Result<(BTreeMap<u64, &'e Entry>, BTreeMap<u64, Value>), Refusal> {
    let served: BTreeMap<u64, &Entry> = entries
        .iter()
        .filter(|entry| matches!(entry.kind, EntryKind::Call | EntryKind::ReadOutput))
        .filter_map(|entry| entry.data["sequence"].as_u64().map(|seq| (seq, entry)))
        .collect();
    let mut outcomes = BTreeMap::new();
    for &seq in served.keys() {
        let row = reader
            .sealed_result(run_id, seq)
            .await
            .map_err(|error| {
                Refusal::new(
                    "io_error",
                    format!("cannot read run {run_id}'s recorded results: {error}"),
                )
            })?
            .ok_or_else(|| {
                Refusal::new(
                    "results_missing",
                    format!("the outcome of call #{seq} of run {run_id} is not recorded"),
                )
                .hint(RECORD_RESULTS_HINT)
                .sequence(seq)
            })?;
        let unreadable = || {
            Refusal::new(
                "results_unreadable",
                format!(
                    "the recorded outcome of call #{seq} of run {run_id} does not open: changed, \
                     moved from another call, or sealed under another `callgate.result-key`"
                ),
            )
            .sequence(seq)
        };
        let bytes = key.open(run_id, seq, &row).map_err(|_| unreadable())?;
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| unreadable())?;
        outcomes.insert(seq, value);
    }
    Ok((served, outcomes))
}

/// Whether `entry` records a call of run `run_id` to `tool` whose
/// arguments were redacted, so only the journal MAC key could match them.
fn recorded_redacted(entry: &Entry, run_id: &str, tool: &str) -> bool {
    entry.kind == EntryKind::Call
        && entry.run_id == run_id
        && entry.data["tool"].as_str() == Some(tool)
        && (entry.data.get("args_mac").is_some() || entry.data["redacted"] == Value::Bool(true))
}

/// The replay's side of the worker: every call and read answered from the
/// record, nothing sent or written.
struct ReplayHost<'a> {
    run_id: &'a str,
    served: &'a BTreeMap<u64, &'a Entry>,
    outcomes: &'a BTreeMap<u64, Value>,
    /// How the journal is read: with no secret and no MAC key, as `replay`
    /// loads none (item 3).
    config: JournalConfig,
    divergence: Mutex<Option<Divergence>>,
}

impl ReplayHost<'_> {
    /// The recorded outcome of `seq`, when `matches` says its entry records
    /// this call; otherwise the replay stops, naming it.
    fn answer(
        &self,
        seq: u64,
        tool: &str,
        arguments: &Value,
        matches: impl FnOnce(&Entry) -> bool,
    ) -> ToolOutcome {
        let recorded = self
            .served
            .get(&seq)
            .filter(|entry| matches(entry))
            .and_then(|_| self.outcomes.get(&seq))
            .and_then(outcome_of);
        if let Some(outcome) = recorded {
            return outcome;
        }
        let args_hash = callgate_gate::args_hash(arguments).to_string();
        let redacted = self
            .served
            .get(&seq)
            .is_some_and(|entry| recorded_redacted(entry, self.run_id, tool));
        *self
            .divergence
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Divergence {
            sequence: seq,
            tool: tool.to_owned(),
            args_hash,
            redacted,
        });
        // The host keeps why: the worker gets nothing, and the run ends
        // `Stopped` at this call.
        ToolOutcome::Halt
    }
}

impl ToolHost for ReplayHost<'_> {
    async fn call(
        &self,
        seq: u64,
        tool: &str,
        arguments: Map<String, Value>,
        _position: callgate_proto::Position,
    ) -> ToolOutcome {
        let arguments = Value::Object(arguments);
        self.answer(seq, tool, &arguments, |entry| {
            records_call(&self.config, entry, self.run_id, seq, tool, &arguments)
        })
    }

    fn output(&self, _stream: callgate_proto::Stream, _chunk: &str) {
        // What the script printed comes with its end (`done` or `failed`).
    }

    async fn read_output(&self, seq: u64, read: OutputRead) -> ToolOutcome {
        let arguments = json!({"handle": read.handle, "offset": read.offset, "limit": read.limit});
        self.answer(seq, READ_OUTPUT, &arguments, |entry| {
            records_read(
                &self.config,
                entry,
                self.run_id,
                seq,
                &read.handle,
                read.offset,
                read.limit,
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call_entry(tool: &str, data: Value) -> Entry {
        let mut data = data;
        data["tool"] = json!(tool);
        data["sequence"] = json!(1);
        Entry {
            run_id: "run_1".to_owned(),
            index: 2,
            kind: EntryKind::Call,
            data,
            prev_hash: None,
            hash: String::new(),
        }
    }

    /// L1 of the review of #277: a call recorded with redacted arguments
    /// stops the replay as one it cannot match, not as one the record
    /// lacks; any other unmatched call is one the record lacks.
    #[test]
    fn jrn_005_a_call_recorded_redacted_is_named_as_unmatchable() {
        let cases = [
            (
                call_entry("svc.ping", json!({"args_mac": "ab", "redacted": true})),
                "svc.ping",
                true,
            ),
            (
                call_entry("svc.ping", json!({"args_hash": "cd"})),
                "svc.ping",
                false,
            ),
            (
                call_entry("svc.other", json!({"args_mac": "ab", "redacted": true})),
                "svc.ping",
                false,
            ),
        ];
        for (entry, tool, redacted) in cases {
            let served = BTreeMap::from([(1, &entry)]);
            let outcomes = BTreeMap::new();
            let host = ReplayHost {
                run_id: "run_1",
                served: &served,
                outcomes: &outcomes,
                config: JournalConfig::default(),
                divergence: Mutex::new(None),
            };
            let arguments = json!({"x": "svc-token-jrn-005"});
            let outcome = host.answer(1, tool, &arguments, |entry| {
                records_call(&host.config, entry, host.run_id, 1, tool, &arguments)
            });
            assert!(matches!(outcome, ToolOutcome::Halt), "{entry:?}");
            let diverged = host
                .divergence
                .into_inner()
                .expect("lock")
                .expect("a divergence");
            assert_eq!(diverged.sequence, 1);
            assert_eq!(diverged.tool, tool);
            assert_eq!(diverged.redacted, redacted, "{entry:?}");
        }
    }
}
