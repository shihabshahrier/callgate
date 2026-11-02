//! `execute_code` (EXP-002, EXE-002): a script runs in the Tier 0 worker
//! pool as one run of mode `code`. Each tool call it makes is a call of that
//! run, decided by the gate and journaled like any other ([`Calls::call`]),
//! so the worker only ever asks.
//!
//! - The pool starts on the first script and stays warm (runtime.md,
//!   "Worker pool"). If it cannot start, `execute_code` answers
//!   `executor_unavailable`, and callgate's log says why.
//! - What enters the worker is redacted: the stubs are written from the
//!   redacted tool listings, and each result and error message is redacted
//!   before the script sees it (no secret in the worker; CRD-003).
//! - What the model gets is what the script printed, its final value, the
//!   run id and each call's status; a failed script also gets what it
//!   printed before it failed (DX-002 `script_error` or `limit_exceeded`).

use std::fmt;
use std::path::PathBuf;
use std::sync::Mutex;

use callgate_catalog::{Normalized, normalize};
use callgate_exec::{Executor, RunOutcome, RunRequest, Sandbox, ToolHost, ToolOutcome, WorkerPool};
use callgate_journal::{RunEnd, SecretValues as _};
use callgate_mcp::{CallContext, error_result};
use callgate_policy::Caller;
use callgate_proto::errors::{ErrorCode, ModelError};
use callgate_proto::{FailureKind, Language, Position, Stream};
use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::{Map, Value, json};

use crate::calls::{CallEnd, Calls, Dispatch, dispatch_error, unknown_tool};

/// How a script names a tool in messages: `server.tool`.
const NEXT_TOOL: &str = "Call the tools the script's servers offer; `search_tools` finds them.";

/// Runs scripts on a worker pool that starts on first use.
pub(crate) struct Scripts {
    worker: PathBuf,
    size: usize,
    pool: tokio::sync::Mutex<Option<WorkerPool>>,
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
                    "The script sandbox could not start on this machine; `callgate doctor` and \
                     callgate's log say why.",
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
        let host = Host {
            calls,
            run_id: &run_id,
            summary: Mutex::new(Vec::new()),
        };
        let outcome = pool.run(request, &host).await;
        let summary = host
            .summary
            .into_inner()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (answer, end) = match outcome {
            Ok(RunOutcome::Done { output, value, .. }) => {
                (done(&run_id, output, &value, &summary), RunEnd::Done)
            }
            Ok(RunOutcome::Failed {
                kind,
                message,
                line,
                partial_output,
                ..
            }) => (
                failed(&run_id, kind, &message, line, &partial_output, &summary),
                RunEnd::Failed,
            ),
            Ok(other) => {
                tracing::warn!(outcome = ?other, "a script ended in a way this build does not know");
                (internal(&run_id, &summary), RunEnd::Failed)
            }
            Err(error) => {
                tracing::warn!(error = %error, run_id = %run_id, "the script could not run");
                (internal(&run_id, &summary), RunEnd::Failed)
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

/// The script's side of the host: its tool calls, as calls of its run.
struct Host<'a> {
    calls: &'a Calls,
    run_id: &'a str,
    summary: Mutex<Vec<Summary>>,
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
/// `None` adds nothing).
fn done(run_id: &str, mut output: String, value: &Value, summary: &[Summary]) -> CallToolResult {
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
    let calls: Vec<Value> = summary.iter().map(Summary::json).collect();
    let text = if output.is_empty() {
        format!(
            "The script printed nothing.\n\n{}",
            trailer(run_id, summary)
        )
    } else {
        format!("{output}\n{}", trailer(run_id, summary))
    };
    let mut result = CallToolResult::success(vec![ContentBlock::text(text)]);
    result.structured_content = Some(json!({
        "output": output,
        "run_id": run_id,
        "calls": calls,
        "truncated": false,
    }));
    result
}

/// The answer to a script that failed: a DX-002 error, then what it printed
/// before it failed.
fn failed(
    run_id: &str,
    kind: FailureKind,
    message: &str,
    line: Option<u32>,
    partial_output: &str,
    summary: &[Summary],
) -> CallToolResult {
    let place = line.map_or_else(String::new, |line| format!(" at line {line}"));
    let (code, what, reason, next) = match kind {
        FailureKind::Limit => (
            ErrorCode::LimitExceeded,
            format!("The script was stopped{place}: {message}."),
            "It hit one of its run's limits, so callgate stopped it.".to_owned(),
            "Do less in one script: fewer calls, smaller values, or print only what you need.",
        ),
        FailureKind::Syntax => (
            ErrorCode::ScriptError,
            format!("The script does not parse{place}: {message}."),
            "It must be valid Python.".to_owned(),
            "Fix the syntax and run it again.",
        ),
        FailureKind::UnsupportedFeature => (
            ErrorCode::ScriptError,
            format!("The script uses a feature callgate's Python does not have{place}: {message}."),
            "Scripts run in Monty, a subset of Python without classes with inheritance, \
             generators and some modules."
                .to_owned(),
            "Write it without that feature and run it again.",
        ),
        FailureKind::Runtime => (
            ErrorCode::ScriptError,
            format!("The script failed{place}: {message}."),
            "It raised an exception that it did not catch.".to_owned(),
            "Fix the script and run it again; what it printed before is below.",
        ),
        FailureKind::Internal => return internal(run_id, summary),
    };
    let calls: Vec<Value> = summary.iter().map(Summary::json).collect();
    let error = ModelError::new(code, what, reason, next)
        .details(json!({"run_id": run_id, "line": line, "calls": calls}));
    let mut result = error_result(&error);
    let printed = if partial_output.is_empty() {
        "It printed nothing before it failed.".to_owned()
    } else {
        format!("What it printed before it failed:\n{partial_output}")
    };
    result.content.push(ContentBlock::text(format!(
        "{printed}\n\n{}",
        trailer(run_id, summary)
    )));
    result
}

/// The answer when the worker itself failed (callgate's log has the cause).
fn internal(run_id: &str, summary: &[Summary]) -> CallToolResult {
    let calls: Vec<Value> = summary.iter().map(Summary::json).collect();
    let error = ModelError::new(
        ErrorCode::InternalError,
        "callgate could not finish running the script.",
        "The sandboxed worker running it stopped unexpectedly; it has been replaced.",
        "Run the script again; if it keeps failing, tell the user (callgate's log has the cause).",
    )
    .details(json!({"run_id": run_id, "calls": calls}));
    error_result(&error)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn exe_002_a_finished_script_returns_its_output_value_and_calls() {
        let answer = done("run_1", "hello\n".into(), &json!("done"), &summary());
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
        let answer = done("run_2", "n".into(), &json!({"a": [1]}), &[]);
        assert_eq!(
            answer.structured_content.expect("s")["output"],
            "n\n{\"a\":[1]}\n"
        );
        let answer = done("run_3", String::new(), &Value::Null, &[]);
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
            "partial\n",
            &summary()[..1],
        );
        assert_eq!(answer.is_error, Some(true));
        let structured = answer.structured_content.clone().expect("structured");
        assert_eq!(structured["code"], "script_error");
        assert_eq!(structured["details"]["line"], 2);
        assert_eq!(structured["details"]["run_id"], "run_1");
        let texts = texts(&answer);
        assert_eq!(texts.len(), 2);
        assert!(texts[0].starts_with(
            "script_error: The script failed at line 2: ZeroDivisionError: division by zero."
        ));
        assert!(texts[1].starts_with("What it printed before it failed:\npartial\n"));

        let limit = failed(
            "run_2",
            FailureKind::Limit,
            "the script ran longer than 500 ms",
            None,
            "",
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
            "",
            &[],
        );
        let shown = serde_json::to_string(&internal).expect("json");
        assert!(shown.contains("internal_error"), "{shown}");
        assert!(!shown.contains("/home/"), "{shown}");
    }
}
