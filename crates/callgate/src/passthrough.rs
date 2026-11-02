//! Passthrough mode (EXP-003): every downstream tool, unchanged, as
//! `<server>__<tool>`, and every call through the gate.
//!
//! Each call is a run of its own (#36): the run and the call are journaled,
//! the gate decides (and journals its decision), and only an allowed call
//! goes to the dispatcher, with the gate's permit. A refusal reaches the
//! model as a DX-002 error. A name that is no listed tool is refused before
//! the gate, since there is no call to decide on, and the attempt is
//! journaled as a run with a rejected call (#74).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use callgate_gate::{Call, Decision, Gate, Outcome, RunState};
use callgate_journal::{
    CallRecord, CallStatus, Journal, RejectedCall, ResultRecord, RunEnd, RunFinished, RunRecord,
};
use callgate_mcp::{CallContext, DispatchError, Dispatcher, Surface, error_result};
use callgate_policy::Caller;
use callgate_proto::errors::{ErrorCode, ModelError};
use rmcp::ErrorData;
use rmcp::model::{CallToolRequestParams, CallToolResult, Tool};
use serde_json::{Value, json};
use tokio::task::JoinSet;

use crate::redaction::LoadedSecrets;

/// What separates the server from the tool in a passthrough name.
pub(crate) const SEPARATOR: &str = "__";

/// Longest downstream tool name passed through, in characters (the MCP
/// guidance for tool names).
const MAX_TOOL_NAME_CHARS: usize = 128;

/// A passthrough call is the only call of its run.
const SEQUENCE: u64 = 1;

/// The passthrough surface.
pub(crate) struct Passthrough {
    dispatcher: Arc<Dispatcher>,
    gate: Gate,
    journal: Arc<Journal>,
    /// Server names, in the order the config lists them.
    servers: Vec<String>,
    /// Each server's tools as last listed, by their downstream names.
    listings: Mutex<HashMap<String, HashSet<String>>>,
    run_ids: RunIds,
    /// What is redacted from every answer and tool list (CRD-003).
    secrets: Arc<LoadedSecrets>,
}

impl fmt::Debug for Passthrough {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Passthrough")
            .field("servers", &self.servers)
            .finish_non_exhaustive()
    }
}

impl Passthrough {
    pub(crate) fn new(
        dispatcher: Arc<Dispatcher>,
        gate: Gate,
        journal: Arc<Journal>,
        servers: Vec<String>,
        run_ids: RunIds,
        secrets: Arc<LoadedSecrets>,
    ) -> Self {
        Self {
            dispatcher,
            gate,
            journal,
            servers,
            listings: Mutex::new(HashMap::new()),
            run_ids,
            secrets,
        }
    }

    fn listings(&self) -> MutexGuard<'_, HashMap<String, HashSet<String>>> {
        self.listings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// `server`'s tools that can be passed through, now, and remembers their
    /// names for routing.
    async fn list(&self, server: &str) -> Result<Vec<Tool>, DispatchError> {
        let tools = usable(server, self.dispatcher.list_tools(server).await?);
        let names = tools.iter().map(|tool| tool.name.to_string()).collect();
        self.listings().insert(server.to_owned(), names);
        Ok(tools)
    }

    /// Whether `server` lists `tool`: from its last listing, or, when that
    /// does not have it, from a new one.
    async fn offers(&self, server: &str, tool: &str) -> Result<bool, DispatchError> {
        let known = self
            .listings()
            .get(server)
            .map(|names| names.contains(tool));
        if known == Some(true) {
            return Ok(true);
        }
        let tools = self.list(server).await?;
        Ok(tools.iter().any(|listed| listed.name == tool))
    }

    /// Starts the run of one passthrough call.
    async fn start(&self, from: &CallContext) -> String {
        let run_id = self.run_ids.next();
        let mut run = RunRecord::without_script(&run_id).mode("passthrough");
        if let Some(client) = from.client() {
            run = run.client(client);
        }
        self.journal.run_started(run).await;
        run_id
    }

    /// A call refused before the gate, because its name is no tool that is
    /// offered (or the tool could not be looked up): nothing is decided or
    /// dispatched, but the attempt is journaled as a run with a rejected
    /// call (#74; threat model A3, probing for tools).
    async fn reject(
        &self,
        name: &str,
        arguments: Value,
        error: &ModelError,
        from: &CallContext,
    ) -> CallToolResult {
        let run_id = self.start(from).await;
        let started = Instant::now();
        let call = RejectedCall::new(&run_id, SEQUENCE, name, arguments, error.code().as_str())
            .caller(Caller::Direct);
        self.journal.rejected(call).await;
        log_call(
            &run_id,
            name,
            "rejected",
            &[],
            started,
            error.code().as_str(),
        );
        let answer = error_result(error);
        self.finish(&run_id, RunEnd::Rejected, &answer).await;
        answer
    }

    /// One passthrough call, as a run of its own.
    async fn run(
        &self,
        name: &str,
        server: &str,
        tool: &str,
        arguments: Value,
        from: &CallContext,
    ) -> CallToolResult {
        let run_id = self.start(from).await;
        let namespaced = format!("{server}.{tool}");
        let started = Instant::now();
        let argument_bytes = serde_json::to_vec(&arguments).map_or(0, |bytes| bytes.len());
        // The call record goes first: it admits the gate's decision.
        self.journal
            .call(CallRecord::new(
                &run_id,
                SEQUENCE,
                &namespaced,
                arguments.clone(),
            ))
            .await;
        let call = Call::new(&namespaced, arguments).caller(Caller::Direct);
        let permit = match self.gate.check(&call, &RunState::new(&run_id)).await {
            Outcome::Allowed(permit) => permit,
            Outcome::Denied(decision) => {
                let verdict = decision.verdict.as_str();
                log_call(
                    &run_id,
                    &namespaced,
                    verdict,
                    &decision.rules,
                    started,
                    "denied",
                );
                let answer = error_result(&denial(name, &decision));
                self.finish(&run_id, RunEnd::Denied, &answer).await;
                return answer;
            }
            Outcome::NeedsApproval(ticket) => {
                let decision = ticket.decision();
                let verdict = decision.verdict.as_str();
                log_call(
                    &run_id,
                    &namespaced,
                    verdict,
                    &decision.rules,
                    started,
                    "denied",
                );
                let answer = error_result(&denial(name, decision));
                self.finish(&run_id, RunEnd::Denied, &answer).await;
                return answer;
            }
        };
        let rules = permit.rules().to_vec();
        // data.md, "Journal": no audit, no action.
        if self.journal.ensure_writable(&run_id).is_err() {
            let answer = error_result(&ModelError::new(
                ErrorCode::JournalError,
                format!("callgate could not record the call to `{name}`, so it did not make it."),
                "No call is made without its record in the journal.",
                "Try again later; if it keeps failing, tell the user the journal is unavailable.",
            ));
            log_call(
                &run_id,
                &namespaced,
                "allow",
                &rules,
                started,
                "journal_error",
            );
            self.finish(&run_id, RunEnd::Failed, &answer).await;
            return answer;
        }

        let dispatched = Instant::now();
        let outcome = self.dispatcher.call(permit, call).await;
        let duration_ms = u64::try_from(dispatched.elapsed().as_millis()).unwrap_or(u64::MAX);
        let (status, recorded, answer, end) = match outcome {
            Ok(result) => {
                let status = if result.is_error == Some(true) {
                    CallStatus::ToolError
                } else {
                    CallStatus::Ok
                };
                let recorded = serde_json::to_value(&result).unwrap_or(Value::Null);
                (status, recorded, result, RunEnd::Done)
            }
            Err(error) => {
                tracing::warn!(tool = %namespaced, error = %error, "passthrough call failed");
                let error = dispatch_error(name, &error);
                let recorded = error.structured();
                (
                    CallStatus::Failed,
                    recorded,
                    error_result(&error),
                    RunEnd::Failed,
                )
            }
        };
        let result_bytes = serde_json::to_vec(&recorded).map_or(0, |bytes| bytes.len());
        self.journal
            .result(ResultRecord::new(&run_id, SEQUENCE, status, recorded).duration_ms(duration_ms))
            .await;
        log_call(
            &run_id,
            &namespaced,
            "allow",
            &rules,
            started,
            status.as_str(),
        );
        // Sizes only, never values (data.md, "Telemetry").
        tracing::debug!(
            run_id = %run_id,
            tool = %namespaced,
            argument_bytes,
            result_bytes,
            "call sizes",
        );
        self.finish(&run_id, end, &answer).await;
        answer
    }

    /// Ends the run; its output is `answer`, as the client receives it.
    async fn finish(&self, run_id: &str, end: RunEnd, answer: &CallToolResult) {
        let size = serde_json::to_vec(answer).map_or(0, |bytes| bytes.len());
        let finished =
            RunFinished::new(run_id, end).output_size(u64::try_from(size).unwrap_or(u64::MAX));
        self.journal.run_finished(finished).await;
    }
}

#[async_trait]
impl Surface for Passthrough {
    async fn list_tools(&self) -> Result<Vec<Tool>, ErrorData> {
        Ok(self.secrets.tools(self.listed_tools().await))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        from: &CallContext,
    ) -> Result<CallToolResult, ErrorData> {
        // Whatever the answer, a loaded secret in it does not reach the model.
        Ok(self.secrets.result(self.answer(request, from).await))
    }
}

impl Passthrough {
    /// Every server's tools, as `<server>__<tool>`.
    async fn listed_tools(&self) -> Vec<Tool> {
        let mut listing = JoinSet::new();
        for server in &self.servers {
            let dispatcher = self.dispatcher.clone();
            let server = server.clone();
            listing.spawn(async move {
                let tools = dispatcher.list_tools(&server).await;
                (server, tools)
            });
        }
        let mut listed = HashMap::new();
        while let Some(joined) = listing.join_next().await {
            if let Ok((server, tools)) = joined {
                listed.insert(server, tools);
            }
        }

        let mut tools = Vec::new();
        for server in &self.servers {
            match listed.remove(server) {
                Some(Ok(offered)) => {
                    let offered = usable(server, offered);
                    let names = offered.iter().map(|tool| tool.name.to_string()).collect();
                    self.listings().insert(server.clone(), names);
                    tools.extend(offered.into_iter().map(|mut tool| {
                        tool.name = format!("{server}{SEPARATOR}{}", tool.name).into();
                        tool
                    }));
                }
                Some(Err(error)) => tracing::warn!(
                    server = %server,
                    error = %error,
                    "passthrough: the server's tools are left out of the list",
                ),
                None => tracing::warn!(
                    server = %server,
                    "passthrough: listing the server's tools stopped; they are left out",
                ),
            }
        }
        tools
    }

    /// The answer to one call, before redaction.
    async fn answer(&self, request: CallToolRequestParams, from: &CallContext) -> CallToolResult {
        let name = request.name.as_ref();
        let arguments = Value::Object(request.arguments.clone().unwrap_or_default());
        let Some((server, tool)) = name
            .split_once(SEPARATOR)
            .filter(|(server, tool)| !server.is_empty() && !tool.is_empty())
        else {
            let error = unknown_tool(
                name,
                "Passthrough tool names have the form `<server>__<tool>`.",
            );
            return self.reject(name, arguments, &error, from).await;
        };
        if !self.servers.iter().any(|known| known == server) {
            let error = unknown_tool(name, &format!("No server is named `{server}`."));
            return self.reject(name, arguments, &error, from).await;
        }
        match self.offers(server, tool).await {
            Ok(true) => {}
            Ok(false) => {
                let error = unknown_tool(
                    name,
                    &format!("Server `{server}` does not list a tool `{tool}`."),
                );
                return self.reject(name, arguments, &error, from).await;
            }
            Err(error) => {
                tracing::warn!(server = %server, error = %error, "passthrough: cannot list tools");
                let error = dispatch_error(name, &error);
                return self.reject(name, arguments, &error, from).await;
            }
        }
        self.run(name, server, tool, arguments, from).await
    }
}

/// The tools of `server` that can be passed through: each name 1 to 128
/// characters of letters, digits, `_`, `-` and `.`, and the first of any
/// duplicates. Tool names come from the server, so they are checked.
fn usable(server: &str, tools: Vec<Tool>) -> Vec<Tool> {
    let mut seen = HashSet::new();
    tools
        .into_iter()
        .filter(|tool| {
            let name = tool.name.as_ref();
            let valid = (1..=MAX_TOOL_NAME_CHARS).contains(&name.chars().count())
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
            if !valid {
                tracing::warn!(
                    server,
                    "passthrough: a tool with an invalid name is left out"
                );
                return false;
            }
            if !seen.insert(name.to_owned()) {
                tracing::warn!(
                    server,
                    tool = name,
                    "passthrough: a duplicate tool is left out"
                );
                return false;
            }
            true
        })
        .collect()
}

fn unknown_tool(name: &str, reason: &str) -> ModelError {
    ModelError::new(
        ErrorCode::UnknownTool,
        format!("There is no tool `{name}`."),
        reason,
        "Use a tool from tools/list.",
    )
}

/// What the model is told about a call the gate did not allow. A denial
/// names the rule that decided and its reason, and nothing else of the
/// policy (DX-002).
fn denial(name: &str, decision: &Decision) -> ModelError {
    let rule = decision.rule.as_deref();
    let error = match decision.code.as_deref() {
        Some("decision_log_unavailable") => {
            return ModelError::new(
                ErrorCode::DecisionLogUnavailable,
                format!(
                    "callgate could not record its decision about `{name}`, so it did not make \
                     the call."
                ),
                "No call is made without its decision in the journal.",
                "Try again later; if it keeps failing, tell the user the journal is unavailable.",
            );
        }
        Some("approval_unavailable") => ModelError::new(
            ErrorCode::ApprovalUnavailable,
            match rule {
                Some(rule) => format!("`{name}` needs a person's approval (rule `{rule}`)."),
                None => format!("`{name}` needs a person's approval."),
            },
            decision.reason.clone().unwrap_or_else(|| {
                "Approvals are not available in this version of callgate, so the call was not \
                 made."
                    .to_owned()
            }),
            "Do not retry this call; ask the user to make it, or to change the policy.",
        ),
        Some("no_matching_rule") => ModelError::new(
            ErrorCode::Denied,
            format!("`{name}` is not allowed."),
            "No rule in the policy allows this tool, and callgate denies what no rule allows.",
            "Do not retry this call; ask the user.",
        ),
        _ => ModelError::new(
            ErrorCode::Denied,
            match rule {
                Some(rule) => format!("`{name}` is not allowed by rule `{rule}`."),
                None => format!("`{name}` is not allowed."),
            },
            decision
                .reason
                .clone()
                .unwrap_or_else(|| "The policy denies this call.".to_owned()),
            "Do not retry this call; ask the user.",
        ),
    };
    match rule {
        Some(rule) => error.details(json!({"rule": rule})),
        None => error,
    }
}

/// What the model is told about a call that did not produce a result. The
/// dispatcher's own message can name host paths or secret names, so only a
/// server's protocol error, which the server wrote for its client, is passed
/// on; the rest goes to the log.
fn dispatch_error(name: &str, error: &DispatchError) -> ModelError {
    shown_error(name, error.code(), error.server(), error.message())
}

/// [`dispatch_error`], from the error's code, server and message.
fn shown_error(name: &str, code: &str, server: Option<&str>, message: &str) -> ModelError {
    let server = server.unwrap_or("?");
    let may_have_run = "The call may or may not have taken effect; check before you repeat it.";
    match code {
        "server_unavailable" => ModelError::new(
            ErrorCode::ServerUnavailable,
            format!("The call to `{name}` failed: server `{server}` is unavailable."),
            "callgate could not start or reach the server, or the connection closed.",
            may_have_run,
        ),
        "timeout" => ModelError::new(
            ErrorCode::Timeout,
            format!("The call to `{name}` failed: server `{server}` did not answer in time."),
            "Each request to a server has a time limit (`timeout` in its config).",
            may_have_run,
        ),
        "protocol_error" => ModelError::new(
            ErrorCode::ProtocolError,
            format!("The call to `{name}` failed with a protocol error."),
            sentence(message),
            "Check the arguments against the tool's input schema, then try again.",
        ),
        "unsupported_response" => ModelError::new(
            ErrorCode::UnsupportedResponse,
            format!("The call to `{name}` got an answer callgate cannot pass on."),
            sentence(message),
            "Use another tool, or ask the user to make this call without callgate.",
        ),
        "invalid_name"
        | "secret_missing"
        | "value_too_short"
        | "read_only"
        | "insecure_file"
        | "invalid_file"
        | "unreadable_file"
        | "invalid_entry"
        | "backend_unavailable" => ModelError::new(
            ErrorCode::CredentialsUnavailable,
            format!("The call to `{name}` failed: server `{server}` has no usable credentials."),
            "callgate could not read the secret this server's settings refer to.",
            "Ask the user to set up the server's secret (`callgate secrets set`).",
        ),
        _ => ModelError::new(
            ErrorCode::InternalError,
            format!("The call to `{name}` failed inside callgate."),
            "This is not caused by the call.",
            "Tell the user; callgate's log has the details.",
        ),
    }
}

/// `text` as a sentence: a capital first letter and a final stop.
fn sentence(text: &str) -> String {
    let text = text.trim();
    let mut chars = text.chars();
    let mut out: String = match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => return String::new(),
    };
    if !out.ends_with(['.', '!', '?']) {
        out.push('.');
    }
    out
}

/// Run ids: `run_` and a ULID, 48 bits of milliseconds and 80 bits that
/// start random per process and count up, in Crockford base32. Ids differ
/// within a process, and across processes but for a 1 in 2^80 chance.
#[derive(Debug)]
pub(crate) struct RunIds {
    start: u128,
    counter: AtomicU64,
}

impl RunIds {
    /// Ids from a random start, from the operating system.
    pub(crate) fn new() -> Result<Self, getrandom::Error> {
        let mut seed = [0u8; 16];
        getrandom::fill(&mut seed)?;
        Ok(Self::from_seed(u128::from_be_bytes(seed)))
    }

    fn from_seed(seed: u128) -> Self {
        Self {
            start: seed & LOW_80,
            counter: AtomicU64::new(0),
        }
    }

    pub(crate) fn next(&self) -> String {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0)
            & ((1 << 48) - 1);
        let count = u128::from(self.counter.fetch_add(1, Ordering::Relaxed));
        let value = (millis << 80) | (self.start.wrapping_add(count) & LOW_80);
        let mut id = String::with_capacity(4 + 26);
        id.push_str("run_");
        // 26 digits of 5 bits each; the first holds the top 3 bits.
        for digit in (0..26).rev() {
            let index = ((value >> (digit * 5)) & 0x1f) as usize;
            id.push(char::from(CROCKFORD[index]));
        }
        id
    }
}

const LOW_80: u128 = (1 << 80) - 1;
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// The one `info` line of a call (#103): its run, tool, verdict, the rules
/// that matched, how long it took and how it ended. Never its arguments or
/// result (data.md, "Telemetry").
fn log_call(
    run_id: &str,
    tool: &str,
    verdict: &str,
    rules: &[String],
    started: Instant,
    outcome: &str,
) {
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    tracing::info!(
        run_id = %run_id,
        tool = %tool,
        verdict = %verdict,
        rule_ids = ?rules,
        duration_ms,
        outcome = %outcome,
        "call",
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exp_003_run_ids_are_ulids_and_differ() {
        let ids = RunIds::from_seed(LOW_80);
        let first = ids.next();
        let second = ids.next();
        assert_ne!(first, second);
        for id in [&first, &second] {
            let ulid = id.strip_prefix("run_").expect("prefix");
            assert_eq!(ulid.len(), 26);
            assert!(ulid.bytes().all(|b| CROCKFORD.contains(&b)), "{id}");
            assert!(
                ulid.as_bytes()[0] <= b'7',
                "the top digit holds 3 bits: {id}"
            );
        }
        // The random part wrapped from all ones to zero.
        assert!(second.ends_with(&"0".repeat(16)), "{second}");
    }

    /// The decision `policy` makes about `tool`.
    async fn decided(policy: Vec<callgate_policy::Rule>, tool: &str) -> Decision {
        let policy = callgate_policy::Policy::new(policy).expect("policy");
        let gate = Gate::new(policy, Arc::new(callgate_gate::MemoryDecisionLog::new()));
        match gate
            .check(&Call::new(tool, json!({})), &RunState::new("run_1"))
            .await
        {
            Outcome::Denied(decision) => decision,
            other => panic!("not denied: {other:?}"),
        }
    }

    /// A denial names the deciding rule and its reason, and no other rule
    /// that matched; a default deny names no rule.
    #[tokio::test]
    async fn exp_003_a_denial_names_only_the_deciding_rule() {
        use callgate_policy::{Rule, Verdict};

        let decision = decided(
            vec![
                Rule::new("allow-repo", Verdict::Allow).tools(["repo.*"]),
                Rule::new("no-pull-requests", Verdict::Deny)
                    .tools(["repo.create_pull_request"])
                    .reason("Pull requests need a person."),
            ],
            "repo.create_pull_request",
        )
        .await;
        let error = denial("repo__create_pull_request", &decision);
        assert_eq!(error.code(), ErrorCode::Denied);
        assert_eq!(
            error.text(),
            "denied: `repo__create_pull_request` is not allowed by rule `no-pull-requests`. \
             Pull requests need a person. Do not retry this call; ask the user."
        );
        assert!(!error.structured().to_string().contains("allow-repo"));
        assert!(
            !error
                .structured()
                .to_string()
                .contains(&decision.policy_hash.to_string())
        );

        let unmatched = decided(Vec::new(), "crm.update_customer").await;
        let error = denial("crm__update_customer", &unmatched);
        assert_eq!(error.code(), ErrorCode::Denied);
        assert_eq!(error.details_value(), None);
        assert!(error.message().contains("`crm__update_customer`"));
    }

    #[test]
    fn exp_003_a_server_protocol_error_is_passed_on_as_a_sentence() {
        let shown = shown_error(
            "repo__list_issues",
            "protocol_error",
            Some("repo"),
            "the server answered with error -32602: missing field `owner`",
        );
        assert_eq!(shown.code(), ErrorCode::ProtocolError);
        assert_eq!(
            shown.reason(),
            "The server answered with error -32602: missing field `owner`."
        );
    }

    #[test]
    fn exp_003_dispatch_errors_keep_host_details_out() {
        let shown = shown_error(
            "repo__list_issues",
            "server_unavailable",
            Some("repo"),
            "could not start `/home/someone/bin/repo-server`: No such file or directory",
        );
        assert_eq!(shown.code(), ErrorCode::ServerUnavailable);
        assert!(
            !shown.structured().to_string().contains("/home/"),
            "{shown}"
        );

        let shown = shown_error(
            "repo__list_issues",
            "secret_missing",
            Some("repo"),
            "it needs a secret that is not available: `github-token` in /home/someone/.config",
        );
        assert_eq!(shown.code(), ErrorCode::CredentialsUnavailable);
        assert!(
            !shown.structured().to_string().contains("/home/"),
            "{shown}"
        );
    }
}
