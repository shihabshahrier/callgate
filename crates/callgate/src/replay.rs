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
//! - **What it compares (OQ3; F1 of the review of #277).** The output as
//!   the client was shown it (cut at the run's `output_kb`), how many bytes
//!   the script printed in all, how the run ended (`done`, or `failed` with
//!   the same failure and limit), and whether every recorded call and read
//!   was made. A worker that dies or breaks the protocol is no replay at
//!   all: `io_error`.
//! - **What it refuses (criterion 4, OQ2, item 4; F2 to F4 of the review of
//!   #277), before any worker starts.** A run that is no script run
//!   (`not_a_script_run`), a script the journal kept cut
//!   (`script_truncated`) or redacted (`script_redacted`), a start whose
//!   limits no config could give or whose script is longer than this build
//!   runs (`results_unreadable`), a run
//!   with no end (`run_not_finished`), an end that kept no output
//!   (`output_missing`), an output the journal kept redacted
//!   (`output_redacted`), a run whose stubs or a call's outcome is not
//!   recorded (`results_missing`), and one whose rows do not open
//!   (`results_unreadable`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Mutex;

use callgate_exec::{
    BatchCall, Executor, OutputRead, PoolOptions, RunOutcome, RunRequest, Sandbox, ToolHost,
    ToolOutcome, WorkerPool,
};
use callgate_journal::{
    Entry, EntryKind, JournalConfig, JournalReader, ResultKey, STUBS_SEQUENCE, StoreError,
    records_call, records_read, verify_chain,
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
    /// `run_not_finished`, `output_missing`, `output_redacted`,
    /// `results_missing`, `results_unreadable`, `store_busy`, or `io_error`.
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

    /// The store did not give what this replay reads of it
    /// ([`store_failure`](crate::runs::store_failure)).
    fn store(error: &StoreError, message: impl Into<String>) -> Self {
        let (code, message) = crate::runs::store_failure(error, message);
        Self::new(code, message)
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
    /// them; `None` when the record's arguments there are redacted, since
    /// an unkeyed hash of arguments the journal bound only by MAC would let
    /// a reader test guesses (F2 of the review of #277).
    pub args_hash: Option<String>,
    /// Whether the record holds a call to the same tool at this sequence
    /// whose arguments were redacted (L1 of the review of #277): they are
    /// bound by their MAC under the journal MAC key, which `replay` never
    /// loads, so it cannot tell whether the replay's call is the one
    /// recorded.
    pub redacted: bool,
}

/// How a run ended, as `run_finished` records it and as a replay compares
/// it (F1 of the review of #277).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct End {
    /// `done` or `failed` (a recording may also hold `denied` or
    /// `rejected`; a replay stopped at a call it cannot serve is
    /// `stopped`).
    pub state: String,
    /// How a failed script failed in its worker: `syntax`,
    /// `unsupported_feature`, `runtime` or `limit`. `None` in a recording
    /// made before callgate kept it, which then is not compared.
    pub failure: Option<String>,
    /// The limit that stopped it, as the journal names limits.
    pub limit: Option<String>,
}

impl End {
    fn of(data: &Value) -> End {
        let text = |key: &str| data[key].as_str().map(str::to_owned);
        End {
            state: text("state").unwrap_or_default(),
            failure: text("failure"),
            limit: text("limit"),
        }
    }

    /// Whether a replay that ended as `self` ended as `recorded` did.
    fn agrees(&self, recorded: &End) -> bool {
        self.state == recorded.state
            && self.limit == recorded.limit
            && recorded
                .failure
                .as_ref()
                .is_none_or(|failure| self.failure.as_ref() == Some(failure))
    }

    /// `done`, `failed (runtime)` or `failed (limit: cpu_time)`.
    pub fn text(&self) -> String {
        match (&self.failure, &self.limit) {
            (_, Some(limit)) => format!("{} (limit: {limit})", self.state),
            (Some(failure), None) => format!("{} ({failure})", self.state),
            (None, None) => self.state.clone(),
        }
    }

    /// `{"state", "failure", "limit"}`.
    pub fn json(&self) -> Value {
        json!({"state": self.state, "failure": self.failure, "limit": self.limit})
    }
}

/// A recorded call or read the replay did not make (F1 of the review of
/// #277): the first by sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Missed {
    /// Its sequence.
    pub sequence: u64,
    /// `server.tool`, or `callgate.read_output`.
    pub tool: String,
}

/// What a replay gave, against the recording.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replayed {
    /// The run replayed.
    pub run_id: String,
    /// Whether the output as shown, its total size and the run's end are
    /// the recording's, every call was the recorded one, and every recorded
    /// call was made.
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
    /// The first recorded call or read the replay did not make, if any.
    pub missed: Option<Missed>,
    /// How the replay ended.
    pub end: End,
    /// How the recording ended.
    pub recorded_end: End,
}

/// Replays run `run_id` of the journal `reader` reads, opening its recorded
/// rows with `key`, in a worker started from `worker`.
pub async fn replay(
    reader: &JournalReader,
    run_id: &str,
    key: &ResultKey,
    worker: &Path,
) -> Result<Replayed, Refusal> {
    let unreadable_journal = |error: &StoreError| {
        Refusal::store(
            error,
            format!("cannot read the journal of run {run_id}: {error}"),
        )
    };
    // What is served is decided from these entries, so only an intact
    // chain is trusted, as for a resume (forward note 3 of #218). An entry
    // that does not decode, or whose text is not callgate's, is no intact
    // chain either (#498, #425).
    let unverified = |error: &dyn std::fmt::Display| {
        Refusal::new(
            "results_unreadable",
            format!("the journal of run {run_id} does not verify: {error}"),
        )
    };
    let entries = reader
        .entries(run_id)
        .await
        .map_err(|error| {
            if error.is_undecodable() {
                unverified(&error)
            } else {
                unreadable_journal(&error)
            }
        })?
        .entries;
    verify_chain(&entries).map_err(|error| unverified(&error))?;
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
    // F4 of the review of #277: the end first, so a run with nothing to
    // compare is refused before any worker starts.
    let ended = ended(reader, run_id, &entries).await?;
    // The calls first, so `results_missing` names the first call with none.
    let unsent = ended_unanswered(&entries);
    let (served, outcomes) = recorded(reader, run_id, key, &entries, &unsent).await?;
    let stubs = stubs(reader, run_id, key, &facts).await?;

    let host = ReplayHost {
        run_id,
        served: &served,
        outcomes: &outcomes,
        unsent: &unsent,
        config: JournalConfig::default(),
        divergence: Mutex::new(None),
        made: Mutex::new(std::collections::BTreeSet::new()),
    };
    let request = facts.limits.apply(
        RunRequest::new(run_id, Language::Python, &facts.script)
            .tools(stubs.stubs, stubs.names)
            .parameters(stubs.parameters)
            .seed(facts.seed)
            .clock_ms(facts.clock_ms),
    );
    // A worker for the run's recorded memory limit (#584).
    let options = PoolOptions::new(1).memory_mb(facts.limits.memory_mb);
    let pool = WorkerPool::start_with(Sandbox::new(worker), options)
        .await
        .map_err(|error| {
            Refusal::new(
                "io_error",
                format!("the script sandbox could not start: {error}"),
            )
        })?;
    let outcome = pool.run(request, &host).await;
    let ended_by_a_call = matches!(&outcome, Ok(RunOutcome::Ended { limit: None, .. }));
    let divergence = host
        .divergence
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    let worker_failed = |what: String| {
        Refusal::new(
            "io_error",
            format!("the replay's worker {what}, so run {run_id} was not replayed"),
        )
    };
    // F1 of the review of #277: a worker that dies or breaks the protocol
    // is no replay at all, so it is refused, never compared.
    let (printed, end) = match outcome {
        Ok(RunOutcome::Done { output, value, .. }) => (
            with_value(output, &value),
            End {
                state: "done".to_owned(),
                failure: None,
                limit: None,
            },
        ),
        Ok(RunOutcome::Failed {
            violation: Some(violation),
            ..
        }) => {
            return Err(worker_failed(format!(
                "broke the sandbox protocol ({})",
                violation.kind.as_str()
            )));
        }
        Ok(RunOutcome::Failed {
            kind: callgate_proto::FailureKind::Internal,
            message,
            ..
        }) => {
            return Err(worker_failed(format!("failed: {message}")));
        }
        Ok(RunOutcome::Failed {
            kind,
            partial_output,
            limit,
            ..
        }) => (
            partial_output,
            End {
                state: "failed".to_owned(),
                failure: crate::script::failure_kind(kind).map(str::to_owned),
                limit: limit.map(|limit| limit.as_str().to_owned()),
            },
        ),
        // The recorded denial that ended the run ended it again (APP-008):
        // the record's `too_many_denials` is served as the end.
        Ok(RunOutcome::Ended { partial_output, .. }) => (
            partial_output,
            End {
                state: "denied".to_owned(),
                failure: None,
                limit: None,
            },
        ),
        // A call the record lacks stopped it (`divergence`).
        Ok(RunOutcome::Stopped { .. }) => (
            String::new(),
            End {
                state: "stopped".to_owned(),
                failure: None,
                limit: None,
            },
        ),
        Ok(other) => {
            return Err(worker_failed(format!(
                "ended in a way this build does not know: {other:?}"
            )));
        }
        Err(error) => return Err(worker_failed(format!("failed: {error}"))),
    };
    let shown = show(printed, facts.limits.output_bytes(), |_| None);
    let output_bytes = shown.truncated["total_bytes"]
        .as_u64()
        .unwrap_or(u64::try_from(shown.text.len()).unwrap_or(u64::MAX));
    // Every recorded call and read was made; after a divergence the replay
    // stopped early, which the divergence says. A run that call k ended may
    // have read after it sent k, while other calls were out: the replay,
    // which has k's end at once, need not make a recorded read above k
    // (D2 of the ruling on #291's replay). One below k is still required.
    let made = host
        .made
        .into_inner()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // The call whose recorded end ended the replay, when one did (APP-008):
    // the first one made whose recorded outcome is the run's end.
    let ended_at = ended_by_a_call
        .then(|| {
            made.iter().copied().find(|seq| {
                outcomes
                    .get(seq)
                    .and_then(outcome_of)
                    .is_some_and(|outcome| matches!(outcome, ToolOutcome::End(_)))
            })
        })
        .flatten();
    let after_the_end = |seq: u64, entry: &Entry| {
        entry.kind == EntryKind::ReadOutput && ended_at.is_some_and(|at| seq > at)
    };
    let missed = divergence
        .is_none()
        .then(|| {
            served
                .iter()
                .find(|(seq, entry)| !made.contains(*seq) && !after_the_end(**seq, entry))
                .map(|(seq, entry)| Missed {
                    sequence: *seq,
                    tool: entry.data["tool"]
                        .as_str()
                        .unwrap_or(READ_OUTPUT)
                        .to_owned(),
                })
        })
        .flatten();
    let matched = divergence.is_none()
        && missed.is_none()
        && end.agrees(&ended.end)
        && ended
            .output
            .as_ref()
            .is_none_or(|output| *output == shown.text)
        && ended.bytes.is_none_or(|bytes| bytes == output_bytes);
    Ok(Replayed {
        run_id: run_id.to_owned(),
        matched,
        output: shown.text,
        output_bytes,
        recorded_output: ended.output,
        recorded_bytes: ended.bytes,
        divergence,
        missed,
        end,
        recorded_end: ended.end,
    })
}

/// How a recorded run ended, which a replay compares with its own end.
struct Ended {
    /// The output as the client was shown it. `None` for a stored run that
    /// a resume ended at its refusal: no one was shown any output, so only
    /// its end is compared (F4 of the design review of #291).
    output: Option<String>,
    /// What the script printed in all, when recorded.
    bytes: Option<u64>,
    /// How it ended.
    end: End,
}

/// Run `run_id`'s end, or why there is nothing to compare a replay with
/// (F2 and F4 of the review of #277): no `run_finished`
/// (`run_not_finished`, naming the run's state), an end that kept no output
/// (`output_missing`), or an output the journal kept redacted
/// (`output_redacted`).
async fn ended(reader: &JournalReader, run_id: &str, entries: &[Entry]) -> Result<Ended, Refusal> {
    let Some(finished) = entries
        .iter()
        .rev()
        .find(|entry| entry.kind == EntryKind::RunFinished)
    else {
        let now = crate::clock::now_ms(crate::clock::from_env().as_ref());
        let status = reader
            .run(run_id, now)
            .await
            .ok()
            .flatten()
            .map(|(row, _)| row.status);
        let state = match status.as_deref() {
            Some("waiting") => "it is waiting for a person's approval",
            Some("running") => "it is still running",
            Some("interrupted") => {
                "it was interrupted: the serve that went on with it stopped mid-way, and \
                 `resume_run` continues it"
            }
            Some("abandoned") => "it was abandoned: callgate stopped before it recorded the end",
            Some("expired") => "its approval request expired, and no serve has ended it yet",
            Some("closed") => {
                "one of its approval requests is missing from the store, and no serve has ended \
                 it yet"
            }
            Some("denied") => {
                "a person denied the request it waits for, and no serve has ended it yet"
            }
            _ => "the journal holds no end for it",
        };
        return Err(Refusal::new(
            "run_not_finished",
            format!("run {run_id} has not finished, so there is no output to compare: {state}"),
        ));
    };
    let data = &finished.data;
    // A stored run ended at its refusal (APP-006): its `run_finished` names
    // the request, and keeps no output, since no one was shown any.
    if data["output"].is_null() && data["approval_id"].is_string() && data["state"] == "denied" {
        return Ok(Ended {
            output: None,
            bytes: None,
            end: End::of(data),
        });
    }
    let Some(output) = data["output"].as_str() else {
        return Err(Refusal::new(
            "output_missing",
            format!(
                "run {run_id} ended `{}` and kept no output (the host stopped it, or its worker \
                 failed), so there is nothing to compare a replay with",
                End::of(data).text()
            ),
        ));
    };
    if data["output_redacted"] == json!(true) {
        return Err(Refusal::new(
            "output_redacted",
            format!(
                "the journal kept run {run_id}'s output redacted (it held a secret's value); \
                 replay loads no secret, so it would print what the journal hides"
            ),
        ));
    }
    Ok(Ended {
        output: Some(output.to_owned()),
        bytes: data["printed_bytes"].as_u64(),
        end: End::of(data),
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
            // The stored script's own length, not a constant: a store can
            // hold scripts cut at 1 MiB (before #580) and at 64 KiB (the
            // reviewer's finding 2 of 8114954764 on #580).
            let of = data["script_bytes"]
                .as_u64()
                .map_or_else(String::new, |bytes| format!(" of the {bytes} bytes"));
            return Err(Refusal::new(
                "script_truncated",
                format!(
                    "the journal kept only the first {} bytes{of} of run {run_id}'s script, so \
                     the script that ran is not there to replay",
                    script.len()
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
            // Every denial too, the one that ended the run included.
            denials_per_run: None,
        };
        // F3 of the review of #277: the journal is an input (threat-model
        // B5: its chain is not keyed), so a start whose limits no config
        // could give is refused, and no worker runs under them.
        let changed = |field: &str, what: String| {
            Refusal::new(
                "results_unreadable",
                format!(
                    "run {run_id}'s start records `{field}` {what}, which no config can give: the \
                     journal was changed"
                ),
            )
        };
        for (field, max) in crate::config::EXECUTE_LIMITS {
            let value = data[*field].as_u64().unwrap_or(0);
            let max = u64::try_from(*max).unwrap_or(u64::MAX);
            if !(1..=max).contains(&value) {
                return Err(changed(field, format!("= {value}, outside 1 to {max}")));
            }
        }
        // A script longer than this build runs is refused before a worker
        // starts. A build before #580 kept one up to 1 MiB whole, with a
        // chain that holds, and a rewritten, re-chained store looks the
        // same; replay cannot tell the two apart, so it says what it sees
        // and never that the journal was changed (the architect's 8114999768
        // on #580). The chain's own check is what says that.
        if script.len() > callgate_journal::MAX_SCRIPT_BYTES {
            return Err(Refusal::new(
                "results_unreadable",
                format!(
                    "run {run_id}'s start records a script of {} bytes, longer than the {} \
                     bytes this build runs, so it cannot be replayed here",
                    script.len(),
                    callgate_journal::MAX_SCRIPT_BYTES
                ),
            ));
        }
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
    /// The renaming the stubs were written with (#399). A run recorded
    /// before it was kept has none: it recorded its calls under the stub's
    /// names, and its replay makes them so again.
    parameters: BTreeMap<String, Vec<(String, String)>>,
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
            Refusal::store(
                &error,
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
    let parameters = match value.get("parameters") {
        None => BTreeMap::new(),
        Some(parameters) => serde_json::from_value(parameters.clone()).map_err(|_| unreadable())?,
    };
    if crate::script::hex(&stubs_hash(&stubs)) != facts.stubs_hash {
        return Err(unreadable());
    }
    Ok(Stubs {
        stubs,
        names,
        parameters,
    })
}

/// The calls the run ended before it answered (APP-008; F4 of the design
/// review of #291): each one's result is `abandoned` for `not_sent`, a call
/// callgate decided and never sent (R5 of its re-check). The script never
/// got them, so there is no outcome to serve: a replay that ends at that
/// denial ends where the run did. A call out when its run ended
/// (`run_ended`, `run_wall_time`) is not one: it may have reached its
/// server, and its missing result refuses the replay (`results_missing`).
fn ended_unanswered(entries: &[Entry]) -> BTreeSet<u64> {
    entries
        .iter()
        .filter(|entry| {
            entry.kind == EntryKind::Result
                && entry.data["status"] == "abandoned"
                && entry.data["reason"] == crate::calls::NOT_SENT
        })
        .filter_map(|entry| entry.data["sequence"].as_u64())
        .collect()
}

/// Run `run_id`'s calls and reads by sequence, and the outcome recorded for
/// each, opened with `key`: `results_missing` names the first sequence
/// with none, and `results_unreadable` one that does not open (item 4).
/// A call in `unsent` was never answered, and has none.
async fn recorded<'e>(
    reader: &JournalReader,
    run_id: &str,
    key: &ResultKey,
    entries: &'e [Entry],
    unsent: &BTreeSet<u64>,
) -> Result<(BTreeMap<u64, &'e Entry>, BTreeMap<u64, Value>), Refusal> {
    let served: BTreeMap<u64, &Entry> = entries
        .iter()
        .filter(|entry| matches!(entry.kind, EntryKind::Call | EntryKind::ReadOutput))
        .filter_map(|entry| entry.data["sequence"].as_u64().map(|seq| (seq, entry)))
        .collect();
    let mut outcomes = BTreeMap::new();
    for &seq in served.keys().filter(|seq| !unsent.contains(seq)) {
        let row = reader
            .sealed_result(run_id, seq)
            .await
            .map_err(|error| {
                Refusal::store(
                    &error,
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
    /// The calls the run ended before it answered ([`ended_unanswered`]).
    unsent: &'a BTreeSet<u64>,
    /// How the journal is read: with no secret and no MAC key, as `replay`
    /// loads none (item 3).
    config: JournalConfig,
    divergence: Mutex<Option<Divergence>>,
    /// The sequences answered from the record, so a replay that skips a
    /// recorded call does not match (F1 of the review of #277).
    made: Mutex<std::collections::BTreeSet<u64>>,
}

impl ReplayHost<'_> {
    /// The recorded outcome of `seq`, when `matches` says its entry records
    /// this call; otherwise the replay stops, naming it. A recorded value is
    /// given as it is, unmeasured (the architect's ruling 8258338033 on
    /// #788): a replay's promise is what the script had the first time.
    /// Only a build before #788 recorded a value past `MAX_VALUE_DEPTH`. One
    /// nested 61 or 62 levels is given and replayed, since its `result`
    /// message, which wraps it in 2 levels, stays within the 64 a reader
    /// takes. From 63 the worker refuses the message, and the replay is
    /// refused as `io_error` and exits 1.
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
            self.made
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(seq);
            return outcome;
        }
        let redacted = self
            .served
            .get(&seq)
            .is_some_and(|entry| recorded_redacted(entry, self.run_id, tool));
        let args_hash = (!redacted).then(|| callgate_gate::args_hash(arguments).to_string());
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

/// Delivers what a batch gathered before it stopped, then `halt`, the
/// outcome of call `seq` that stopped it (N4 of the re-check of #291): the
/// pool hands outcomes over in `seq` order, so one held back would leave
/// the worker waiting for it until its wall time, and the divergence
/// unreported until then. For the same reason each call of `skipped`
/// before `seq`, one the run never sent and that the batch set aside, gets
/// `Halt` too (F5 of the re-check at `fc0021d5`); the divergence named
/// stays call `seq`'s.
fn halt_after(
    done: &tokio::sync::mpsc::UnboundedSender<(u64, ToolOutcome)>,
    gathered: Vec<(u64, ToolOutcome)>,
    end: Option<(u64, ToolOutcome)>,
    skipped: &[BatchCall],
    seq: u64,
    halt: ToolOutcome,
) {
    for outcome in gathered.into_iter().chain(end) {
        let _ = done.send(outcome);
    }
    for call in skipped.iter().filter(|call| call.seq < seq) {
        let _ = done.send((call.seq, ToolOutcome::Halt));
    }
    let _ = done.send((seq, halt));
}

impl ToolHost for ReplayHost<'_> {
    /// Each call of a batch, in sequence, as a live run delivers them
    /// (F4 of the design review of #291): every outcome but the end first,
    /// and the end, the call that ended the run, last, since a run ends once
    /// it is delivered. A call the run never sent (`unsent`) counts as made
    /// when the record shows it so and the batch holds that end, and one
    /// before the end gets the end at its turn, as live (R1 of the re-check
    /// of #291); else it is one the record cannot serve, and the replay
    /// stops there. A divergence stops the batch.
    async fn calls(
        &self,
        calls: Vec<BatchCall>,
        done: tokio::sync::mpsc::UnboundedSender<(u64, ToolOutcome)>,
    ) {
        let mut end = None;
        let mut outcomes = Vec::new();
        let mut unsent = Vec::new();
        for call in calls {
            if self.unsent.contains(&call.seq) {
                unsent.push(call);
                continue;
            }
            let outcome = self
                .call(call.seq, &call.tool, call.arguments, call.position)
                .await;
            match outcome {
                ToolOutcome::Halt => {
                    halt_after(&done, outcomes, end, &unsent, call.seq, outcome);
                    return;
                }
                ToolOutcome::End(_) if end.is_none() => end = Some((call.seq, outcome)),
                outcome => outcomes.push((call.seq, outcome)),
            }
        }
        for call in unsent {
            let arguments = Value::Object(call.arguments);
            if end.is_none() {
                // Nothing in the batch ended the run: the record has no
                // answer for this call, and the replay stops at it. It is
                // the first set aside, so none before it waits.
                let outcome = self.answer(call.seq, &call.tool, &arguments, |_| false);
                halt_after(&done, outcomes, end, &[], call.seq, outcome);
                return;
            }
            let recorded = self.served.get(&call.seq).is_some_and(|entry| {
                records_call(
                    &self.config,
                    entry,
                    self.run_id,
                    call.seq,
                    &call.tool,
                    &arguments,
                )
            });
            if !recorded {
                // The record has no such call: the replay stops at it. Each
                // set aside before it was made, and has the end if it is
                // before the end.
                let outcome = self.answer(call.seq, &call.tool, &arguments, |_| false);
                halt_after(&done, outcomes, end, &[], call.seq, outcome);
                return;
            }
            self.made
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(call.seq);
            // A call before the end (an ask not asked once the batch's
            // decision ended the run) gets the end at its turn, as live (R1
            // of the re-check of #291).
            if let Some((at, outcome)) = &end
                && call.seq < *at
            {
                outcomes.push((call.seq, outcome.clone()));
            }
        }
        for outcome in outcomes.into_iter().chain(end) {
            let _ = done.send(outcome);
        }
    }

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
    use callgate_testkit::gate::FixedState as _;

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

    /// R5 of the re-check of #291: only a call recorded `not_sent` (decided
    /// and never sent) is one the run ended before answering. A call out
    /// when its run ended (`run_ended`, `run_wall_time`) may have reached
    /// its server, so its missing result refuses the replay
    /// (`results_missing`), as before F4.
    #[test]
    fn app_008_only_a_not_sent_call_is_one_the_run_never_answered() {
        let result = |seq: u64, reason: &str| Entry {
            run_id: "run_1".to_owned(),
            index: seq + 10,
            kind: EntryKind::Result,
            data: json!({"sequence": seq, "status": "abandoned", "reason": reason}),
            prev_hash: None,
            hash: String::new(),
        };
        let entries = [
            result(1, "not_sent"),
            result(2, "run_ended"),
            result(3, "run_wall_time"),
        ];
        assert_eq!(ended_unanswered(&entries), BTreeSet::from([1]));
    }

    /// The ruling 8131433496 on #588: a call nobody could be asked about got
    /// its error, and its script went on. Its `failed` result does not make
    /// it one the run never answered, so its recorded error is served, and a
    /// replay does not stop there. It is tested here, over the chain, since
    /// no script makes such a call: the worker refuses arguments that nest
    /// over 64 levels or hold a key serde_json keeps for itself, and the host
    /// refuses a worker's message that does.
    #[tokio::test]
    async fn app_005_a_call_refused_when_asked_is_served_from_the_record() {
        use std::sync::Arc;

        use callgate_gate::{Call, Gate, InForce, RunState};
        use callgate_journal::{
            CallRecord, CallStatus, Journal, JournalConfig, ResultRecord, RunRecord, SqliteStore,
        };
        use callgate_policy::{Policy, Rule, Verdict};

        const RUN: &str = "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8";
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let store = Arc::new(SqliteStore::open(&path).await.expect("store"));
        let key = || ResultKey::new([5; 32]);
        let config = JournalConfig::default().result_key(key());
        let journal = Arc::new(Journal::new(store, config));
        let asks = Rule::new("asks", Verdict::Ask).tools(["svc.refund"]);
        let in_force = InForce::of(Policy::new(vec![asks]).expect("policy"));
        let gate = Gate::new(journal.clone());
        journal.run_started(RunRecord::new(RUN, "python")).await;
        for seq in [1, 2] {
            let arguments = json!({"n": seq});
            let record = CallRecord::new(RUN, seq, "svc.refund", arguments.clone());
            journal.call(record).await;
            let call = Call::new("svc.refund", arguments).sequence(seq);
            gate.check_fixed(&in_force, &call, &RunState::new(RUN).calls(seq - 1))
                .await;
        }
        let error = json!({"code": "invalid_arguments"});
        let refused = ResultRecord::new(RUN, 1, CallStatus::Failed, error.clone())
            .error_code("invalid_arguments");
        journal.result(refused).await;
        journal.record_outcome(RUN, 1, error.clone()).await;
        journal
            .result(ResultRecord::abandoned(RUN, 2, "not_sent"))
            .await;
        journal.flush().await.expect("flushed");

        let entries = journal.entries(RUN).await.expect("the chain");
        let unsent = ended_unanswered(&entries);
        assert_eq!(unsent, BTreeSet::from([2]));
        let reader = JournalReader::open(&path).await.expect("reader");
        let Ok((_, outcomes)) = recorded(&reader, RUN, &key(), &entries, &unsent).await else {
            panic!("the record cannot be served");
        };
        assert_eq!(outcomes, BTreeMap::from([(1, error)]));
    }

    /// F5 of the re-check of #291 at `fc0021d5`: a replay that diverges at
    /// a call after one the run never sent (recorded `not_sent`) halts the
    /// unsent call too. The pool hands outcomes over in `seq` order, so
    /// with nothing for the unsent call the divergence would wait for the
    /// run's wall time. With `[ask 1 not_sent, allow 2, deny 3]` and a
    /// divergence at 2, call 1 gets `Halt` as well, and the divergence named
    /// is still call 2's.
    #[tokio::test]
    async fn app_008_a_divergence_after_an_unsent_call_halts_that_call_too() {
        let served = BTreeMap::new();
        let outcomes = BTreeMap::new();
        let unsent = BTreeSet::from([1]);
        let host = ReplayHost {
            run_id: "run_1",
            served: &served,
            outcomes: &outcomes,
            unsent: &unsent,
            config: JournalConfig::default(),
            divergence: Mutex::new(None),
            made: Mutex::new(std::collections::BTreeSet::new()),
        };
        let position = callgate_proto::Position { line: 1, column: 1 };
        let calls = [(1, "svc.refund"), (2, "svc.ping"), (3, "svc.blocked")]
            .into_iter()
            .map(|(seq, tool)| BatchCall::new(seq, tool.to_owned(), Map::new(), position))
            .collect();
        let (done, mut delivered) = tokio::sync::mpsc::unbounded_channel();
        host.calls(calls, done).await;
        let mut halted = Vec::new();
        while let Ok((seq, outcome)) = delivered.try_recv() {
            assert!(
                matches!(outcome, ToolOutcome::Halt),
                "call {seq}: {outcome:?}"
            );
            halted.push(seq);
        }
        halted.sort_unstable();
        assert_eq!(
            halted,
            [1, 2],
            "every call up to the divergence gets an outcome"
        );
        let diverged = host
            .divergence
            .into_inner()
            .expect("lock")
            .expect("a divergence");
        assert_eq!(diverged.sequence, 2);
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
            let unsent = BTreeSet::new();
            let host = ReplayHost {
                run_id: "run_1",
                served: &served,
                outcomes: &outcomes,
                unsent: &unsent,
                config: JournalConfig::default(),
                divergence: Mutex::new(None),
                made: Mutex::new(std::collections::BTreeSet::new()),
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
            // F2 of the review of #277: no unkeyed hash of arguments the
            // journal bound only by MAC.
            assert_eq!(diverged.args_hash.is_none(), redacted, "{entry:?}");
        }
    }
}
