//! `execute_code` (EXP-002, EXE-002): a script runs in the Tier 0 worker
//! pool as one run of mode `code`. Each tool call it makes is a call of that
//! run, decided by the gate and journaled like any other ([`Calls::call`]),
//! so the worker only ever asks.
//!
//! - The pool starts on the first script and stays warm (runtime.md,
//!   "Worker pool"). If it cannot start, `execute_code` answers
//!   `executor_unavailable`, and a `warn` event says why.
//! - A worker that breaks the sandbox protocol (the clearest sign of an
//!   interpreter escape, threat model A3) is killed, and the attempt is
//!   journaled as a rejected call (`protocol_violation`) and logged.
//! - What enters the worker is redacted: the stubs are written from the
//!   redacted tool listings, and each result and error message is redacted
//!   before the script sees it (no secret in the worker; CRD-003).
//! - What the model gets is what the script printed, its final value, the
//!   run id and each call's status; a failed script also gets what it
//!   printed before it failed (DX-002 `script_error` or `limit_exceeded`).
//! - Output past [`OUTPUT_BYTES`] is cut on a character boundary, and the
//!   whole of it kept under a handle that a later script of the session
//!   reads with `callgate.read_output` (EXE-004, [`Outputs`]). A read is no
//!   tool call: it is not gated, and the journal records it as a
//!   `read_output` entry that names the output's run.

use std::fmt;
use std::path::PathBuf;
use std::sync::Mutex;

use callgate_catalog::{Normalized, normalize};
use callgate_exec::{
    Executor, OutputRead, RunOutcome, RunRequest, Sandbox, ToolHost, ToolOutcome, WorkerPool,
};
use callgate_journal::{OutputRead as ReadRecord, RunEnd, SecretValues as _};
use callgate_mcp::{CallContext, error_result};
use callgate_policy::Caller;
use callgate_proto::errors::{ErrorCode, ModelError};
use callgate_proto::{FailureKind, Language, Position, Stream};
use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::{Map, Value, json};

use crate::calls::{CallEnd, Calls, Dispatch, dispatch_error, unknown_tool};
use crate::outputs::{Outputs, Scope, floor_boundary};

/// Most bytes of output the model is shown: the default `output_kb`, 64 KB.
const OUTPUT_BYTES: usize = 64 * 1024;

/// How a script names a tool in messages: `server.tool`.
const NEXT_TOOL: &str = "Call the tools the script's servers offer; `search_tools` finds them.";

/// Runs scripts on a worker pool that starts on first use.
pub(crate) struct Scripts {
    worker: PathBuf,
    size: usize,
    pool: tokio::sync::Mutex<Option<WorkerPool>>,
    outputs: Outputs,
}

impl fmt::Debug for Scripts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scripts")
            .field("worker", &self.worker)
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

impl Scripts {
    /// Scripts run in `callgate-worker` processes started from `worker`,
    /// `size` of them kept warm.
    pub(crate) fn new(worker: PathBuf, size: usize) -> Self {
        Self {
            worker,
            size: size.max(1),
            pool: tokio::sync::Mutex::new(None),
            outputs: Outputs::default(),
        }
    }

    /// The pool, started now if it is not running.
    async fn pool(&self) -> Result<WorkerPool, ModelError> {
        let mut pool = self.pool.lock().await;
        if let Some(pool) = pool.as_ref() {
            return Ok(pool.clone());
        }
        match WorkerPool::start(Sandbox::new(&self.worker), self.size).await {
            Ok(started) => {
                tracing::info!(workers = self.size, "the script sandbox is ready");
                *pool = Some(started.clone());
                Ok(started)
            }
            Err(error) => {
                tracing::warn!(error = %error, "the script sandbox could not start");
                Err(ModelError::new(
                    ErrorCode::ExecutorUnavailable,
                    "callgate cannot run scripts here.",
                    "The script sandbox could not start on this machine.",
                    "Make each call with `call_tool` instead.",
                ))
            }
        }
    }

    /// Runs `code` as a run of its own, and returns what the model gets.
    pub(crate) async fn run(
        &self,
        calls: &Calls,
        code: &str,
        conversation: Option<&str>,
        from: &CallContext,
    ) -> CallToolResult {
        let pool = match self.pool().await {
            Ok(pool) => pool,
            Err(error) => return error_result(&error),
        };
        let run_id = calls.start_script(conversation, from).await;
        let (stubs, names) = calls.script_tools().await;
        let request = RunRequest::new(&run_id, Language::Python, code).tools(stubs, names);
        let scope = Scope::of(from);
        let host = Host {
            calls,
            run_id: &run_id,
            summary: Mutex::new(Vec::new()),
            outputs: &self.outputs,
            scope: &scope,
        };
        // The whole output, redacted, under a handle (EXE-004).
        let keep = |output: String| self.outputs.store(scope.clone(), &run_id, output);
        let outcome = pool.run(request, &host).await;
        let summary = host
            .summary
            .into_inner()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (answer, end) = match outcome {
            Ok(RunOutcome::Done { output, value, .. }) => (
                done(&run_id, output, &value, &summary, calls.secrets(), keep),
                RunEnd::Done,
            ),
            Ok(RunOutcome::Failed {
                violation: Some(violation),
                stats,
                ..
            }) => {
                let name = calls
                    .secrets()
                    .text(&shown_name(violation.name.as_deref().unwrap_or("")));
                let seq = u64::from(stats.calls) + 1;
                calls
                    .violation(&run_id, seq, &name, violation.kind.as_str())
                    .await;
                tracing::warn!(
                    run_id = %run_id,
                    violation = violation.kind.as_str(),
                    name = %name,
                    "a script's worker broke the sandbox protocol; it was killed",
                );
                (internal(&run_id, &summary, true), RunEnd::Failed)
            }
            Ok(RunOutcome::Failed {
                kind: FailureKind::Internal,
                message,
                ..
            }) => {
                tracing::warn!(run_id = %run_id, error = %message, "a script's worker failed");
                (internal(&run_id, &summary, false), RunEnd::Failed)
            }
            Ok(RunOutcome::Failed {
                kind,
                message,
                line,
                partial_output,
                ..
            }) => (
                failed(
                    &run_id,
                    kind,
                    &message,
                    line,
                    show(calls.secrets().text(&partial_output), keep),
                    &summary,
                ),
                RunEnd::Failed,
            ),
            Ok(other) => {
                tracing::warn!(outcome = ?other, "a script ended in a way this build does not know");
                (internal(&run_id, &summary, false), RunEnd::Failed)
            }
            Err(error) => {
                tracing::warn!(error = %error, run_id = %run_id, "the script could not run");
                (internal(&run_id, &summary, false), RunEnd::Failed)
            }
        };
        calls.finish(&run_id, end, &answer).await;
        answer
    }
}

/// One tool call of a script, as the model sees it in the answer.
#[derive(Debug, Clone)]
struct Summary {
    seq: u64,
    tool: String,
    status: &'static str,
    error_code: Option<&'static str>,
}

impl Summary {
    fn json(&self) -> Value {
        let mut call = json!({"seq": self.seq, "tool": self.tool, "status": self.status});
        if let (Some(code), Value::Object(fields)) = (self.error_code, &mut call) {
            fields.insert("error_code".into(), json!(code));
        }
        call
    }

    fn line(&self) -> String {
        match self.error_code {
            Some(code) if code != self.status => {
                format!("#{} {} {} ({code})", self.seq, self.tool, self.status)
            }
            _ => format!("#{} {} {}", self.seq, self.tool, self.status),
        }
    }
}

/// The script's side of the host: its tool calls, as calls of its run, and
/// its reads of the session's stored outputs.
struct Host<'a> {
    calls: &'a Calls,
    run_id: &'a str,
    summary: Mutex<Vec<Summary>>,
    outputs: &'a Outputs,
    scope: &'a Scope,
}

impl Host<'_> {
    fn record(&self, seq: u64, tool: &str, status: &'static str, error: Option<&ModelError>) {
        let summary = Summary {
            seq,
            tool: tool.to_owned(),
            status,
            error_code: error.map(|e| e.code().as_str()),
        };
        self.summary
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(summary);
    }

    /// `error` with every loaded secret redacted, for the worker.
    fn redacted(&self, error: &ModelError) -> ModelError {
        let secrets = self.calls.secrets();
        let text = |s: &str| match secrets.redact(&Value::String(s.to_owned())) {
            Value::String(text) => text,
            other => other.to_string(),
        };
        ModelError::new(
            error.code(),
            text(error.message()),
            text(error.reason()),
            text(error.next()),
        )
    }
}

impl ToolHost for Host<'_> {
    async fn call(
        &self,
        seq: u64,
        tool: &str,
        arguments: Map<String, Value>,
        _position: Position,
    ) -> ToolOutcome {
        let arguments = Value::Object(arguments);
        let calls = self.calls;
        let known = match tool.split_once('.') {
            Some((server, name)) if calls.servers().iter().any(|s| s == server) => calls
                .lookup(server, name)
                .await
                .map(|found| (server, found)),
            _ => Ok(("", None)),
        };
        let (server, found) = match known {
            Ok((server, Some(found))) => (server, found),
            Ok((_, None)) => {
                let error = unknown_tool(tool, "No connected server offers it now.", NEXT_TOOL);
                calls
                    .reject_in(self.run_id, seq, tool, arguments, &error, Caller::Code)
                    .await;
                self.record(seq, tool, "rejected", Some(&error));
                return ToolOutcome::Error(error);
            }
            Err(error) => {
                let error = dispatch_error(tool, &error);
                calls
                    .reject_in(self.run_id, seq, tool, arguments, &error, Caller::Code)
                    .await;
                self.record(seq, tool, "rejected", Some(&error));
                return ToolOutcome::Error(self.redacted(&error));
            }
        };
        let output_schema = found
            .output_schema
            .as_ref()
            .map(|schema| Value::Object((**schema).clone()));
        let dispatch = Dispatch {
            run_id: self.run_id,
            seq,
            name: tool,
            server,
            tool: &found,
            caller: Caller::Code,
        };
        match calls.call(dispatch, arguments).await {
            CallEnd::Answered(result) => match normalize(&result, output_schema.as_ref()) {
                Normalized::Value(value) => {
                    self.record(seq, tool, "ok", None);
                    // The script never holds a loaded secret (CRD-003).
                    ToolOutcome::Result(calls.secrets().redact(&value))
                }
                Normalized::ToolError { message } => {
                    let error = ModelError::new(
                        ErrorCode::ToolError,
                        format!("`{tool}` reported an error."),
                        message,
                        "Check the arguments against the tool's stub (`get_tool`), or try \
                         another tool.",
                    );
                    self.record(seq, tool, "tool_error", Some(&error));
                    ToolOutcome::Error(self.redacted(&error))
                }
            },
            CallEnd::Denied(error) => {
                self.record(seq, tool, "denied", Some(&error));
                ToolOutcome::Error(self.redacted(&error))
            }
            CallEnd::Failed(error) => {
                self.record(seq, tool, "failed", Some(&error));
                ToolOutcome::Error(self.redacted(&error))
            }
        }
    }

    fn output(&self, _stream: Stream, _chunk: &str) {
        // What the script printed comes with its end (`done` or `failed`).
    }

    async fn read_output(&self, seq: u64, read: OutputRead) -> ToolOutcome {
        match self
            .outputs
            .read(self.scope, &read.handle, read.offset, read.limit)
        {
            Some(page) => {
                let bytes = u64::try_from(page.text.len()).unwrap_or(u64::MAX);
                let record = ReadRecord::read(
                    self.run_id,
                    seq,
                    &read.handle,
                    &page.run_id,
                    page.offset,
                    bytes,
                );
                self.calls.read_output(record).await;
                ToolOutcome::Result(Value::String(page.text))
            }
            None => {
                let record = ReadRecord::unknown(self.run_id, seq, &read.handle);
                self.calls.read_output(record).await;
                ToolOutcome::Error(ModelError::new(
                    ErrorCode::UnknownHandle,
                    "This output is no longer available.",
                    "Outputs are kept for 30 minutes after their last read, up to 64 MiB a \
                     session, and only for the session that made them.",
                    "Run the script that printed it again.",
                ))
            }
        }
    }
}

/// What the model is shown of a run's output: all of it, or, past
/// [`OUTPUT_BYTES`], its start, with the whole kept under a handle.
struct Shown {
    text: String,
    /// `false`, or the handle, the whole output's size and the size shown.
    truncated: Value,
    /// The line after the text when it was cut.
    notice: Option<String>,
}

impl Shown {
    /// The text, then the notice on a line of its own.
    fn with_notice(&self) -> String {
        match &self.notice {
            None => self.text.clone(),
            Some(notice) if self.text.is_empty() || self.text.ends_with('\n') => {
                format!("{}{notice}\n", self.text)
            }
            Some(notice) => format!("{}\n{notice}\n", self.text),
        }
    }
}

/// `output` as the model is shown it. Past [`OUTPUT_BYTES`] it is cut at a
/// character boundary, and `keep` stores the whole of it and returns its
/// handle (`None`: it could not be kept).
fn show(output: String, keep: impl FnOnce(String) -> Option<String>) -> Shown {
    if output.len() <= OUTPUT_BYTES {
        return Shown {
            text: output,
            truncated: json!(false),
            notice: None,
        };
    }
    let cut = floor_boundary(&output, OUTPUT_BYTES);
    let total = output.len();
    let text = output[..cut].to_owned();
    let handle = keep(output);
    let shown = format!("{} of {} shown", size(OUTPUT_BYTES), size(total));
    let notice = match &handle {
        Some(handle) => format!(
            "[output truncated: {shown}. Read more in a script with \
             callgate.read_output(\"{handle}\", offset={cut})]"
        ),
        None => format!("[output truncated: {shown}. The rest could not be kept.]"),
    };
    Shown {
        text,
        truncated: json!({"handle": handle, "total_bytes": total, "returned_bytes": cut}),
        notice: Some(notice),
    }
}

/// `bytes` for people: whole kilobytes as `64 KB`, else one decimal, in KB
/// under a megabyte and MB from there (1 KB is 1,024 bytes, as `output_kb`).
fn size(bytes: usize) -> String {
    const KB: usize = 1024;
    #[allow(clippy::cast_precision_loss)]
    let float = bytes as f64;
    if bytes < KB * KB {
        if bytes.is_multiple_of(KB) {
            format!("{} KB", bytes / KB)
        } else {
            format!("{:.1} KB", float / KB as f64)
        }
    } else {
        format!("{:.1} MB", float / (KB * KB) as f64)
    }
}

/// The calls' lines and the run id, after the output.
fn trailer(run_id: &str, summary: &[Summary]) -> String {
    let count = summary.len();
    let mut out = format!(
        "run {run_id}: {count} tool call{}",
        if count == 1 { "" } else { "s" }
    );
    for call in summary {
        out.push('\n');
        out.push_str(&call.line());
    }
    out
}

/// The answer to a script that finished: what it printed, then its final
/// value on a line of its own (a string as it is, anything else as JSON;
/// `None` adds nothing), redacted and shown as [`show`] cuts it.
fn done(
    run_id: &str,
    mut output: String,
    value: &Value,
    summary: &[Summary],
    secrets: &crate::redaction::LoadedSecrets,
    keep: impl FnOnce(String) -> Option<String>,
) -> CallToolResult {
    let shown = match value {
        Value::Null => None,
        Value::String(text) => Some(text.clone()),
        other => Some(other.to_string()),
    };
    if let Some(shown) = shown {
        if !output.is_empty() && !output.ends_with('\n') {
            output.push('\n');
        }
        output.push_str(&shown);
        output.push('\n');
    }
    let shown = show(secrets.text(&output), keep);
    let calls: Vec<Value> = summary.iter().map(Summary::json).collect();
    let text = if shown.text.is_empty() {
        format!(
            "The script printed nothing.\n\n{}",
            trailer(run_id, summary)
        )
    } else {
        format!("{}\n{}", shown.with_notice(), trailer(run_id, summary))
    };
    let mut result = CallToolResult::success(vec![ContentBlock::text(text)]);
    result.structured_content = Some(json!({
        "output": shown.text,
        "run_id": run_id,
        "calls": calls,
        "truncated": shown.truncated,
    }));
    result
}

/// The answer to a script that failed: a DX-002 error, then what it printed
/// before it failed, as [`show`] cut it.
fn failed(
    run_id: &str,
    kind: FailureKind,
    message: &str,
    line: Option<u32>,
    partial_output: Shown,
    summary: &[Summary],
) -> CallToolResult {
    let place = line.map_or_else(String::new, |line| format!(" at line {line}"));
    let (code, what, reason, next) = match kind {
        FailureKind::Limit => (
            ErrorCode::LimitExceeded,
            format!("The script was stopped{place}: {}", stop(message)),
            "It hit one of its run's limits, so callgate stopped it.".to_owned(),
            "Do less in one script: fewer calls, smaller values, or print only what you need.",
        ),
        FailureKind::Syntax => (
            ErrorCode::ScriptError,
            format!("The script does not parse{place}: {}", stop(message)),
            "It must be valid Python.".to_owned(),
            "Fix the syntax and run it again.",
        ),
        FailureKind::UnsupportedFeature => (
            ErrorCode::ScriptError,
            format!(
                "The script uses a feature callgate's Python does not have{place}: {}",
                stop(message)
            ),
            "Scripts run in Monty, a subset of Python without classes with inheritance, \
             generators and some modules."
                .to_owned(),
            "Write it without that feature and run it again.",
        ),
        FailureKind::Runtime => (
            ErrorCode::ScriptError,
            format!("The script failed{place}: {}", stop(message)),
            "It raised an exception that it did not catch.".to_owned(),
            "Fix the script and run it again; what it printed before is below.",
        ),
        FailureKind::Internal => return internal(run_id, summary, false),
    };
    let calls: Vec<Value> = summary.iter().map(Summary::json).collect();
    let error = ModelError::new(code, what, reason, next).details(json!({
        "run_id": run_id,
        "line": line,
        "calls": calls,
        "truncated": partial_output.truncated,
    }));
    let mut result = error_result(&error);
    let printed = if partial_output.text.is_empty() {
        "It printed nothing before it failed.".to_owned()
    } else {
        format!(
            "What it printed before it failed:\n{}",
            partial_output.with_notice()
        )
    };
    result.content.push(ContentBlock::text(format!(
        "{printed}\n\n{}",
        trailer(run_id, summary)
    )));
    result
}

/// The answer when the worker itself failed. With `journaled`, it broke the
/// sandbox protocol, and the run's journal entry has the cause.
fn internal(run_id: &str, summary: &[Summary], journaled: bool) -> CallToolResult {
    let calls: Vec<Value> = summary.iter().map(Summary::json).collect();
    let (reason, next) = if journaled {
        (
            "The sandboxed worker running it broke the sandbox protocol, so callgate stopped it."
                .to_owned(),
            format!(
                "Do not run it again; tell the user. The journal entry of run `{run_id}` has the \
                 cause."
            ),
        )
    } else {
        (
            "The sandboxed worker running it stopped unexpectedly; it has been replaced."
                .to_owned(),
            format!("Run the script again; if it keeps failing, tell the user (run `{run_id}`)."),
        )
    };
    let error = ModelError::new(
        ErrorCode::InternalError,
        "callgate could not finish running the script.",
        reason,
        next,
    )
    .details(json!({"run_id": run_id, "calls": calls}));
    error_result(&error)
}

/// `text` ending in a full stop, unless it ends in one already.
fn stop(text: &str) -> String {
    let text = text.trim_end();
    if text.ends_with(['.', '!', '?', '…']) {
        text.to_owned()
    } else {
        format!("{text}.")
    }
}

/// A name a worker asked for, as the journal and the log keep it: control
/// characters escaped, cut at 128 characters.
fn shown_name(name: &str) -> String {
    const MAX: usize = 128;
    let escaped: String = name
        .chars()
        .flat_map(|c| {
            let shown: Vec<char> = if c.is_control() {
                c.escape_default().collect()
            } else {
                vec![c]
            };
            shown
        })
        .collect();
    if escaped.chars().count() <= MAX {
        return escaped;
    }
    let mut cut: String = escaped.chars().take(MAX - 1).collect();
    cut.push('…');
    cut
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fake worker over the real protocol: an `sh` script that writes
    /// `ready`, then `frames`, and reads stdin until the host closes it.
    #[cfg(unix)]
    fn fake_worker(dir: &std::path::Path, frames: &[u8]) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;

        let ready = callgate_proto::WorkerMessage::Ready {
            protocol: callgate_proto::PROTOCOL_VERSION,
            engines: vec![Language::Python],
        }
        .encode()
        .expect("ready");
        let data = dir.join("frames.bin");
        std::fs::write(&data, [ready.as_slice(), frames].concat()).expect("frames");
        let script = dir.join("fake-worker");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\n/bin/cat '{}'\nexec /bin/cat > /dev/null\n",
                data.display()
            ),
        )
        .expect("script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("mode");
        script
    }

    /// `Calls` over no servers, a default-deny gate and an in-memory journal.
    fn calls() -> (Calls, std::sync::Arc<callgate_journal::Journal>) {
        use std::sync::Arc;

        use callgate_journal::{Journal, JournalConfig, MemoryStore};

        let journal = Arc::new(Journal::new(
            Arc::new(MemoryStore::new()),
            JournalConfig::default(),
        ));
        let policy = callgate_policy::Policy::new(Vec::new()).expect("policy");
        let gate = callgate_gate::Gate::new(policy, journal.clone());
        let dispatcher = Arc::new(callgate_mcp::Dispatcher::new(Vec::new()).expect("dispatcher"));
        let calls = Calls::new(
            dispatcher,
            gate,
            journal.clone(),
            Vec::new(),
            crate::calls::RunIds::new().expect("run ids"),
            Arc::new(crate::redaction::LoadedSecrets::default()),
        );
        (calls, journal)
    }

    /// A worker that breaks the protocol is killed, and the attempt is
    /// journaled as a rejected call (`protocol_violation`, with the kind and
    /// the name escaped and cut); the answer points at the journal entry.
    #[cfg(unix)]
    #[tokio::test]
    async fn exe_002_a_protocol_violation_is_journaled() {
        use callgate_proto::WorkerMessage;

        let call = |seq: u64, tool: &str| {
            WorkerMessage::Call {
                seq,
                tool: tool.to_owned(),
                arguments: Map::new(),
                position: Position { line: 1, column: 1 },
            }
            .encode()
            .expect("call")
        };
        let hostile = format!("evil\u{1b}[31m{}", "x".repeat(300));
        let oversized = u32::try_from(callgate_proto::MAX_MESSAGE_BYTES + 1)
            .expect("length")
            .to_be_bytes()
            .to_vec();
        let malformed = [5u32.to_be_bytes().as_slice(), b"nope!"].concat();
        let cases: [(&str, Vec<u8>); 4] = [
            ("unknown_name", call(1, &hostile)),
            ("bad_seq", call(7, "repo.list_issues")),
            ("oversized", oversized),
            ("malformed", malformed),
        ];
        for (kind, frames) in cases {
            let dir = tempfile::tempdir().expect("dir");
            let scripts = Scripts::new(fake_worker(dir.path(), &frames), 1);
            let (calls, journal) = calls();
            let answer = scripts
                .run(&calls, "print(1)", None, &CallContext::new())
                .await;
            let shown = serde_json::to_value(&answer).expect("json");
            assert_eq!(
                shown["structuredContent"]["code"], "internal_error",
                "{kind}: {shown}"
            );
            let run_id = shown["structuredContent"]["details"]["run_id"]
                .as_str()
                .expect("run id")
                .to_owned();
            assert!(
                shown["structuredContent"]["next"]
                    .as_str()
                    .is_some_and(|next| next.contains(&format!("journal entry of run `{run_id}`"))),
                "{kind}: {shown}"
            );
            journal.flush().await.expect("flush");
            let entries = journal.entries(&run_id).await.expect("entries");
            let rejected: Vec<&Value> = entries
                .iter()
                .map(|entry| &entry.data)
                .filter(|data| data["code"] == "protocol_violation")
                .collect();
            assert_eq!(rejected.len(), 1, "{kind}: {entries:#?}");
            assert_eq!(rejected[0]["violation"], kind, "{kind}");
            assert_eq!(rejected[0]["caller"], "code", "{kind}");
            if kind == "unknown_name" {
                let tool = rejected[0]["tool"].as_str().expect("tool");
                assert!(tool.starts_with("evil\\u{1b}[31m"), "{tool}");
                assert_eq!(tool.chars().count(), 128, "{tool}");
                assert!(!tool.chars().any(char::is_control), "{tool}");
            }
        }
    }

    fn summary() -> Vec<Summary> {
        vec![
            Summary {
                seq: 1,
                tool: "repo.list_issues".into(),
                status: "ok",
                error_code: None,
            },
            Summary {
                seq: 2,
                tool: "repo.delete".into(),
                status: "denied",
                error_code: Some("denied"),
            },
            Summary {
                seq: 3,
                tool: "repo.slow".into(),
                status: "failed",
                error_code: Some("timeout"),
            },
        ]
    }

    fn texts(result: &CallToolResult) -> Vec<String> {
        result
            .content
            .iter()
            .filter_map(|block| block.as_text().map(|t| t.text.clone()))
            .collect()
    }

    fn none() -> crate::redaction::LoadedSecrets {
        crate::redaction::LoadedSecrets::default()
    }

    /// A `keep` for outputs that are never cut.
    fn never(_: String) -> Option<String> {
        panic!("a short output was kept")
    }

    #[tokio::test]
    async fn exe_004_a_long_output_is_cut_and_kept_redacted() {
        use callgate_secrets::{EnvStore, SecretName, SecretStore as _};

        let loaded = std::sync::Arc::new(crate::redaction::LoadedSecrets::default());
        let store = crate::redaction::Recording::new(
            std::sync::Arc::new(EnvStore::from_vars([(
                "CALLGATE_SECRET_SVC_TOKEN".to_owned(),
                "tok-CANARY-7".to_owned(),
            )])),
            loaded.clone(),
        );
        store
            .get(&SecretName::parse("svc-token").expect("name"), None)
            .await
            .expect("the secret");
        let printed = format!("x{}\ntok-CANARY-7\n", "é".repeat(40_000));
        let kept = Mutex::new(None);
        let answer = done("run_1", printed, &Value::Null, &[], &loaded, |whole| {
            *kept.lock().expect("kept") = Some(whole);
            Some("out_TEST".to_owned())
        });
        let whole = kept
            .into_inner()
            .expect("kept")
            .expect("the output was kept");
        assert!(whole.ends_with("[REDACTED:svc-token]\n"), "kept unredacted");
        let structured = answer.structured_content.clone().expect("structured");
        // Byte 65,536 falls inside a character: the cut moves down to 65,535.
        assert_eq!(
            structured["truncated"],
            json!({"handle": "out_TEST", "total_bytes": whole.len(), "returned_bytes": 65_535})
        );
        let output = structured["output"].as_str().expect("output");
        assert_eq!(output, &whole[..65_535]);
        let text = texts(&answer).join("\n");
        let notice = format!(
            "\n[output truncated: 64 KB of {:.1} KB shown. Read more in a script with \
             callgate.read_output(\"out_TEST\", offset=65535)]\n",
            whole.len() as f64 / 1024.0
        );
        assert!(text.contains(&notice), "{text}");

        // Not kept: said so, with no handle.
        let answer = done(
            "run_2",
            "y".repeat(70_000),
            &Value::Null,
            &[],
            &none(),
            |_| None,
        );
        let structured = answer.structured_content.clone().expect("structured");
        assert_eq!(structured["truncated"]["handle"], Value::Null);
        assert!(
            texts(&answer)[0].contains(
                "[output truncated: 64 KB of 68.4 KB shown. The rest could not be kept.]"
            ),
            "{:?}",
            texts(&answer)
        );

        // A failed script's partial output is cut the same way.
        let answer = failed(
            "run_3",
            FailureKind::Runtime,
            "ValueError: no",
            Some(3),
            show("z".repeat(70_000), |_| Some("out_PART".to_owned())),
            &[],
        );
        let structured = answer.structured_content.clone().expect("structured");
        assert_eq!(structured["details"]["truncated"]["handle"], "out_PART");
        assert_eq!(structured["details"]["truncated"]["returned_bytes"], 65_536);
        assert!(texts(&answer)[1].contains("callgate.read_output(\"out_PART\", offset=65536)"));
    }

    #[test]
    fn exe_004_answers_match_the_declared_output_schema() {
        let tool = crate::code::meta_tools()
            .into_iter()
            .find(|tool| tool.name == "execute_code")
            .expect("execute_code");
        let schema = Value::Object(tool.output_schema.as_deref().cloned().expect("schema"));
        let validator = jsonschema::validator_for(&schema).expect("a valid schema");
        let long = || "y".repeat(70_000);
        for answer in [
            done(
                "run_1",
                "short\n".into(),
                &json!(1),
                &summary(),
                &none(),
                never,
            ),
            done("run_2", long(), &Value::Null, &[], &none(), |_| {
                Some("out_TEST".to_owned())
            }),
            done("run_3", long(), &Value::Null, &[], &none(), |_| None),
        ] {
            let structured = answer.structured_content.expect("structured");
            let errors: Vec<String> = validator
                .iter_errors(&structured)
                .map(|e| e.to_string())
                .collect();
            assert!(errors.is_empty(), "{structured}: {errors:?}");
        }
    }

    #[test]
    fn exe_004_sizes_read_in_kb_and_mb() {
        assert_eq!(size(64 * 1024), "64 KB");
        assert_eq!(size(200_002), "195.3 KB");
        assert_eq!(size(5_000_000), "4.8 MB");
    }

    #[test]
    fn exe_002_a_finished_script_returns_its_output_value_and_calls() {
        let answer = done(
            "run_1",
            "hello\n".into(),
            &json!("done"),
            &summary(),
            &none(),
            never,
        );
        let structured = answer.structured_content.clone().expect("structured");
        assert_eq!(structured["output"], "hello\ndone\n");
        assert_eq!(structured["run_id"], "run_1");
        assert_eq!(structured["truncated"], false);
        assert_eq!(
            structured["calls"],
            json!([
                {"seq": 1, "tool": "repo.list_issues", "status": "ok"},
                {"seq": 2, "tool": "repo.delete", "status": "denied", "error_code": "denied"},
                {"seq": 3, "tool": "repo.slow", "status": "failed", "error_code": "timeout"}
            ])
        );
        assert_eq!(
            texts(&answer),
            [
                "hello\ndone\n\nrun run_1: 3 tool calls\n#1 repo.list_issues ok\n\
              #2 repo.delete denied\n#3 repo.slow failed (timeout)"
            ]
        );

        // Not a string: JSON on its own line; None: nothing; no output.
        let answer = done("run_2", "n".into(), &json!({"a": [1]}), &[], &none(), never);
        assert_eq!(
            answer.structured_content.expect("s")["output"],
            "n\n{\"a\":[1]}\n"
        );
        let answer = done("run_3", String::new(), &Value::Null, &[], &none(), never);
        assert_eq!(answer.structured_content.clone().expect("s")["output"], "");
        assert!(texts(&answer)[0].starts_with("The script printed nothing."));
    }

    #[test]
    fn exe_002_a_failed_script_is_a_dx_002_error_with_its_partial_output() {
        let answer = failed(
            "run_1",
            FailureKind::Runtime,
            "ZeroDivisionError: division by zero",
            Some(2),
            show("partial\n".into(), never),
            &summary()[..1],
        );
        assert_eq!(answer.is_error, Some(true));
        let structured = answer.structured_content.clone().expect("structured");
        assert_eq!(structured["code"], "script_error");
        assert_eq!(structured["details"]["line"], 2);
        assert_eq!(structured["details"]["run_id"], "run_1");
        let blocks = texts(&answer);
        assert_eq!(blocks.len(), 2);
        assert!(blocks[0].starts_with(
            "script_error: The script failed at line 2: ZeroDivisionError: division by zero."
        ));
        assert!(blocks[1].starts_with("What it printed before it failed:\npartial\n"));

        // A message that ends a sentence gets no second stop.
        let denied = failed(
            "run_1",
            FailureKind::Runtime,
            "PermissionError: `open` is not available. Call tools instead.",
            Some(1),
            show(String::new(), never),
            &[],
        );
        let denied = texts(&denied).join("\n");
        assert!(denied.contains("Call tools instead. It raised"), "{denied}");
        assert!(!denied.contains(".."), "{denied}");

        let limit = failed(
            "run_2",
            FailureKind::Limit,
            "the script ran longer than 500 ms",
            None,
            show(String::new(), never),
            &[],
        );
        assert_eq!(
            limit.structured_content.expect("s")["code"],
            "limit_exceeded"
        );

        // The worker's own failure says nothing of the host.
        let internal = failed(
            "run_3",
            FailureKind::Internal,
            "worker stopped: /home/x",
            None,
            show(String::new(), never),
            &[],
        );
        let shown = serde_json::to_string(&internal).expect("json");
        assert!(shown.contains("internal_error"), "{shown}");
        assert!(!shown.contains("/home/"), "{shown}");
    }
}
