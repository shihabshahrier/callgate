//! Code mode (EXP-002; interface.md, "Meta-tools"): `callgate serve` offers
//! `search_tools`, `get_tool`, `call_tool` and `execute_code` instead of the
//! downstream tools.
//!
//! - `search_tools` ranks every server's tools (DIS-001) and describes the
//!   hits at a detail level (DIS-002).
//! - `get_tool` gives one tool's Python stub (DIS-003).
//! - `call_tool` makes one call, as a run of its own with mode `direct`
//!   (#36), through the gate and the journal ([`Calls`]), and returns the
//!   tool's normalized result (TYP-003).
//! - `execute_code` runs a script in the Tier 0 sandbox (EXE-002) as a run
//!   of its own, each of its calls through the gate ([`Scripts`]).
//!
//! Each meta-tool's input schema is closed, and the arguments are checked
//! here, so a mistake comes back as a DX-002 `invalid_arguments` result the
//! model can read, not as a protocol error.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use callgate_catalog::{
    Detail, MAX_RESULTS, Normalized, Note, ObservedType, normalize_redacted, python_tool_stub_named,
};
use callgate_journal::SecretValues;
use callgate_mcp::{CallContext, Surface, error_result};
use callgate_proto::errors::{ErrorCode, ModelError};
use callgate_proto::text::redact_and_cut_chars;
use rmcp::ErrorData;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, JsonObject, Tool,
};
use serde_json::{Value, json};

use crate::approvals::{Replay, Resume};
use crate::calls::{
    Calls, Retried, Shaper, bare_name_next, code_mode_how, dispatch_error, not_allowed, not_listed,
    quarantined_tool, quotable, unknown_tool,
};
use crate::listing::Lookup;
use crate::outputs::Scope;
use crate::redaction::LoadedSecrets;
use crate::script::Scripts;
use crate::sizes::{Keep, Shaped, text_answer};

/// The run mode of a `call_tool` call (#36).
const MODE: &str = "direct";

/// `search_tools`'s `limit` when none is given (as `callgate tools search`'s).
const DEFAULT_LIMIT: u64 = crate::tools::DEFAULT_SEARCH_LIMIT as u64;

/// Longest `search_tools` query, in characters (as `callgate tools search`'s).
const MAX_QUERY_CHARS: usize = crate::tools::MAX_QUERY_CHARS;

/// Longest query repeated back in a message, in characters.
const MAX_ECHO_CHARS: usize = 100;

/// What to do instead of naming a tool that is not offered.
const NEXT: &str = "Find the tool with `search_tools`, then call it by its `server.tool` name.";

const SEARCH_TOOLS: &str = "search_tools";
const GET_TOOL: &str = "get_tool";
const CALL_TOOL: &str = "call_tool";
const EXECUTE_CODE: &str = "execute_code";
const RESUME_RUN: &str = "resume_run";

/// Whether `name` is one of code mode's meta-tools (for `hybrid`, EXP-004).
pub(crate) fn is_meta_tool(name: &str) -> bool {
    matches!(
        name,
        SEARCH_TOOLS | GET_TOOL | CALL_TOOL | EXECUTE_CODE | RESUME_RUN
    )
}

/// The code-mode surface.
#[derive(Clone)]
pub(crate) struct CodeMode {
    calls: Arc<Calls>,
    scripts: Arc<Scripts>,
    tools: Vec<Tool>,
}

impl fmt::Debug for CodeMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodeMode")
            .field("calls", &self.calls)
            .finish_non_exhaustive()
    }
}

impl CodeMode {
    pub(crate) fn new(calls: Arc<Calls>, scripts: Arc<Scripts>) -> Self {
        let mut tools = meta_tools();
        // With an approval channel configured, a script can wait for a
        // person, and `resume_run` continues it (APP-006; Q4 on #280).
        if scripts.resumes() {
            tools.push(resume_run_tool());
        }
        Self {
            calls,
            scripts,
            tools,
        }
    }

    async fn search_tools(
        &self,
        query: &str,
        servers: Option<&[&str]>,
        detail: Detail,
        limit: usize,
    ) -> Result<CallToolResult, ModelError> {
        let catalog = self.calls.catalog().await;
        let hits = catalog.search(query, servers, limit);
        if hits.is_empty() {
            // The model's text: redacted, then cut (#146).
            let shown =
                redact_and_cut_chars(query, MAX_ECHO_CHARS, "…", Some(self.calls.secrets()));
            return Ok(text_result(format!(
                "No tool matches {shown:?}. Try other words, such as what the tool acts on."
            )));
        }
        let names: Vec<&str> = hits.iter().map(|hit| hit.tool.as_str()).collect();
        // TYP-004: the hits' observed types, read before the stubs are
        // written; `name` shows no type.
        let mut observed = HashMap::new();
        if detail != Detail::Name {
            for full in &names {
                if let Some((_, tool)) = catalog.tool(full)
                    && let Some(found) = self.calls.observed(tool, full).await
                {
                    observed.insert((*full).to_owned(), found);
                }
            }
        }
        Ok(text_result(catalog.describe_observed(
            &names,
            detail,
            &|full: &str| observed.get(full).cloned(),
        )))
    }

    async fn get_tool(&self, name: &str) -> Result<CallToolResult, ModelError> {
        if let Some((server, why)) = self.excluded(name) {
            return Err(not_allowed(name, server, why));
        }
        let Some((server, tool)) = self.route(name) else {
            return Err(unknown_tool(
                name,
                "Tool names have the form `server.tool`, with a server callgate knows.",
                NEXT,
            ));
        };
        match self.calls.lookup_shown(server, tool).await {
            // The stub is written from the redacted tool (CRD-003). It
            // states the calling mode of the tool's real name (EXP-004), and
            // its header carries the lock's hash (CON-004). The tool comes
            // with its name in its server's one naming, from the listing the
            // lookup used (#404, item 2 of the review of #416): one listing
            // per request (CON-005), named once.
            Ok((Lookup::Offered(found, _), shown)) => {
                // TYP-004: a tool without an `outputSchema` shows the type
                // its results gave, marked as observed.
                let observed = self
                    .calls
                    .observed(&found, &format!("{server}.{tool}"))
                    .await;
                let note = with_observed(self.calls.note(server, tool), observed);
                let stub = shown.and_then(|(shown, function)| {
                    python_tool_stub_named(
                        server,
                        &shown,
                        &function,
                        note.as_ref(),
                        self.calls.lock_hash().as_deref(),
                    )
                    .ok()
                    .map(|stub| (shown, stub))
                });
                match stub {
                    Some((shown, stub)) => {
                        // A tool whose schema is too large to describe
                        // (TYP-001, #349): its stub is `Any` and says to see
                        // `get_tool`, so `get_tool` shows the schemas
                        // themselves too, as listed and redacted. The stub's
                        // own walk says so (F3 of the design review of #353).
                        if stub.over_budget {
                            return Ok(CallToolResult::success(vec![
                                ContentBlock::text(stub.text),
                                ContentBlock::text(schemas_shown(&shown)),
                            ]));
                        }
                        Ok(text_result(stub.text))
                    }
                    // Redaction left it unusable, or its name was refused:
                    // it is never named some other way.
                    None => Err(unknown_tool(
                        name,
                        &format!("Server `{server}` lists `{tool}`, but it cannot be shown."),
                        NEXT,
                    )),
                }
            }
            Ok((Lookup::Quarantined(changed), _)) => Err(quarantined_tool(server, tool, &changed)),
            Ok((Lookup::NotListed, _)) => {
                Err(unknown_tool(name, &not_listed(name, server, tool), NEXT))
            }
            Err(error) => Err(dispatch_error(name, &error)),
        }
    }

    async fn call_tool(
        &self,
        name: &str,
        arguments: Option<&JsonObject>,
        from: &CallContext,
    ) -> CallToolResult {
        let call_arguments = Value::Object(arguments.cloned().unwrap_or_default());
        let calls = &self.calls;
        if let Some((server, why)) = self.excluded(name) {
            // `[servers]` excludes it (CON-006): never started, nothing sent.
            let error = not_allowed(name, server, why);
            return calls.reject(MODE, name, call_arguments, &error, from).await;
        }
        let Some((server, tool)) = self.route(name) else {
            // A bare tool name names the call it meant (the comments on #228).
            let offering = calls.offering(name).await;
            let next = bare_name_next(
                name,
                &offering,
                |server, tool, _| format!("{server}.{tool}"),
                code_mode_how,
            );
            let error = unknown_tool(
                name,
                "Tool names have the form `server.tool`, with a server callgate knows.",
                next.as_deref().unwrap_or(NEXT),
            );
            return calls.reject(MODE, name, call_arguments, &error, from).await;
        };
        let (found, listed_at) = match calls.lookup(server, tool).await {
            Ok(Lookup::Offered(found, epoch)) => (found, epoch),
            Ok(Lookup::Quarantined(changed)) => {
                let error = quarantined_tool(server, tool, &changed);
                return calls.reject(MODE, name, call_arguments, &error, from).await;
            }
            Ok(Lookup::NotListed) => {
                let error = unknown_tool(name, &not_listed(name, server, tool), NEXT);
                return calls.reject(MODE, name, call_arguments, &error, from).await;
            }
            Err(error) => {
                let error = dispatch_error(name, &error);
                return calls.reject(MODE, name, call_arguments, &error, from).await;
            }
        };
        // EXP-004: `call_tool` is a direct call, so `Calls::call` refuses a
        // code-only tool before the gate. Only a tool the server lists gets
        // there, so a name made up under a code-only pattern stays
        // `unknown_tool`.
        // Code mode forwards no server's progress (decision on #19).
        calls
            .run(
                MODE,
                name,
                server,
                (&found, Some(listed_at)),
                call_arguments,
                from,
                None,
                self,
            )
            .await
    }

    /// A script's run belongs to its request's conversation, which the
    /// client names, never the model (ruling 1 on #209).
    async fn execute_code(&self, code: &str, from: &CallContext) -> CallToolResult {
        self.scripts.run(&self.calls, code, from, self).await
    }

    /// `server.tool`, split at the first dot, when the server is known.
    fn route<'n>(&self, name: &'n str) -> Option<(&'n str, &'n str)> {
        let (server, tool) = name.split_once('.')?;
        (!tool.is_empty() && self.calls.servers().iter().any(|known| known == server))
            .then_some((server, tool))
    }

    /// The server of `name` (`server.tool`) and why, when `[servers]`
    /// excludes it (CON-006).
    fn excluded<'n>(&self, name: &'n str) -> Option<(&'n str, &str)> {
        let (server, _) = name.split_once('.')?;
        self.calls.excluded(server).map(|why| (server, why))
    }
}

#[async_trait]
impl Surface for CodeMode {
    async fn activity(&self, from: &CallContext) {
        self.calls.conversation_activity(from).await;
    }

    async fn list_tools(&self) -> Result<Vec<Tool>, ErrorData> {
        Ok(self.tools.clone())
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        from: &CallContext,
    ) -> Result<CallToolResponse, ErrorData> {
        // A call can wait for its client's answer to an approval (APP-005).
        let answer = match self.calls.approver() {
            Some(approver) => {
                // The call's script, which a plan's `requestState` retry
                // must be (criterion 8b of #397).
                let script = match from.retry() {
                    Some(_) => {
                        let arguments = request.arguments.clone().unwrap_or_default();
                        match MetaToolCall::parse(request.name.as_ref(), &arguments) {
                            Ok(MetaToolCall::ExecuteCode { code }) => Some(code.to_owned()),
                            _ => None,
                        }
                    }
                    None => None,
                };
                let mode = self.clone();
                let retried = from.retry().map(|_| request.clone());
                approver
                    .respond(
                        from,
                        script.as_deref(),
                        retried.as_ref(),
                        Some(self),
                        &*self.calls,
                        move |from| async move { Ok(mode.answer(request, &from).await) },
                    )
                    .await
            }
            None => Ok(self.answer(request, from).await.into()),
        };
        crate::approvals::terminal::write_held_if_asked(&self.calls).await;
        answer
    }
}

/// A direct call's result as code mode shows it (TYP-003): normalized,
/// redacted, and past `result_kb` cut, the rest kept for a later script of
/// the session, as EXE-004 keeps a script's output (DAT-002). A stored
/// one-call run's result is shown so when code mode resumes it (#390).
impl Shaper for CodeMode {
    fn shape(
        &self,
        calls: &Calls,
        run_id: &str,
        name: &str,
        _tool: &Tool,
        result: CallToolResult,
        from: &CallContext,
    ) -> Shaped {
        // Its `structuredContent` was vetted against the tool's output
        // schema as it came back (`Calls::vetted`, #347), so the shape
        // needs no schema of its own.
        let outputs = self.scripts.outputs();
        let scope = Scope::of(from);
        // A kept result carries its run's taint, this call's labels, and
        // its conversation's floor, to a script that reads it (GAT-004;
        // #332).
        let taint = calls.output_why(run_id);
        let keep: Keep<'_> = Box::new(move |text| outputs.store(scope, run_id, text, &taint));
        normalized(
            name,
            &result,
            calls.secrets(),
            calls.size_limits().result_bytes(),
            keep,
        )
    }

    fn offers_resume_run(&self) -> bool {
        self.scripts.resumes()
    }
}

/// A `requestState` retry resumes a stored script run (Q3 on #280): the
/// replay's answer is redacted as every answer of code mode is.
#[async_trait]
impl Resume for CodeMode {
    /// A one-call run's state opens only `call_tool` of its own call (N7 of
    /// the architect's review of #396 at `7f02e192`), and a script's only
    /// `execute_code` of its own script (N13 of the review at `34b9457c`).
    async fn refused(
        &self,
        run_id: &str,
        approval_id: &str,
        retried: &CallToolRequestParams,
    ) -> Option<CallToolResult> {
        let arguments = retried.arguments.clone().unwrap_or_default();
        let parsed = MetaToolCall::parse(retried.name.as_ref(), &arguments);
        let called;
        let retried = match &parsed {
            Ok(MetaToolCall::CallTool { tool, arguments }) => {
                called = Value::Object(arguments.cloned().unwrap_or_default());
                Retried::Call(tool, &called)
            }
            Ok(MetaToolCall::ExecuteCode { code }) => Retried::Script(code),
            _ => Retried::Other,
        };
        self.calls
            .retry_refused(run_id, approval_id, retried, true)
            .await
    }

    async fn next_open(&self, run_id: &str, approval_id: &str) -> Option<String> {
        self.scripts
            .next_open(&self.calls, run_id, approval_id)
            .await
    }

    async fn stores(&self, run_id: &str) -> Result<bool, CallToolResult> {
        self.scripts.stores(run_id).await
    }

    async fn unknown_end(
        &self,
        run_id: &str,
        approval_id: &str,
        from: &CallContext,
    ) -> Option<CallToolResult> {
        let answer = crate::script::unknown_end(&self.calls, run_id, approval_id, from).await?;
        Some(self.calls.secrets().result(answer))
    }

    async fn claim(&self, run_id: &str, approval_id: &str) -> Option<Replay> {
        // A run task from before the claim to the replay's end; none starts
        // once `serve`'s stop has begun, and nothing is claimed then (#383,
        // criterion 7).
        let Some(task) = self.scripts.begin_task(run_id) else {
            return Some(Box::new(|_from: CallContext| {
                Box::pin(async {
                    error_result(&crate::script::stopping(crate::script::Stopped::Resume))
                })
            }));
        };
        let claimed = self.scripts.claim(&self.calls, run_id, approval_id).await?;
        let mode = self.clone();
        Some(Box::new(move |from: CallContext| {
            Box::pin(async move {
                let _task = task;
                let answer = match claimed {
                    Ok(claimed) => {
                        if let Some(waits) = from.stored_waits() {
                            waits.set_has_run(true);
                        }
                        mode.scripts
                            .replay(&mode.calls, claimed, &from, &mode)
                            .await
                    }
                    Err(answer) => answer,
                };
                mode.calls.secrets().result(answer)
            })
        }))
    }
}

impl CodeMode {
    /// The answer to one `tools/call`, redacted.
    async fn answer(&self, request: CallToolRequestParams, from: &CallContext) -> CallToolResult {
        let arguments = request.arguments.clone().unwrap_or_default();
        // The arguments are checked before any meta-tool acts.
        let answer = match MetaToolCall::parse(request.name.as_ref(), &arguments) {
            Err(error) => Err(error),
            Ok(MetaToolCall::SearchTools {
                query,
                servers,
                detail,
                limit,
            }) => {
                self.search_tools(query, servers.as_deref(), detail, limit)
                    .await
            }
            Ok(MetaToolCall::GetTool { name }) => self.get_tool(name).await,
            Ok(MetaToolCall::CallTool { tool, arguments }) => {
                Ok(self.call_tool(tool, arguments, from).await)
            }
            Ok(MetaToolCall::ExecuteCode { code }) => Ok(self.execute_code(code, from).await),
            // Offered only where runs can wait for a person (APP-006).
            Ok(MetaToolCall::ResumeRun { .. }) if !self.scripts.resumes() => Err(unknown_tool(
                RESUME_RUN,
                "Runs here never wait for a person: no approval channel is configured.",
                NEXT,
            )),
            Ok(MetaToolCall::ResumeRun {
                run_id: Some(run_id),
            }) => Ok(self.scripts.resume(&self.calls, run_id, from, self).await),
            Ok(MetaToolCall::ResumeRun { run_id: None }) => {
                Ok(self.scripts.list(&self.calls, from).await)
            }
        };
        // Whatever the answer (search results, stubs, a tool's result or an
        // error), a loaded secret in it does not reach the model (CRD-003).
        let answer = answer.unwrap_or_else(|error| error_result(&error));
        self.calls.secrets().result(answer)
    }
}

/// `note`, with `observed` as the tool's observed return type (TYP-004).
fn with_observed(note: Option<Note>, observed: Option<ObservedType>) -> Option<Note> {
    match observed {
        None => note,
        Some(observed) => Some(Note {
            observed: Some(observed),
            ..note.unwrap_or_default()
        }),
    }
}

/// The schemas of `tool` as callgate shows it (redacted): what `get_tool`
/// adds for a tool whose stub could not describe them (#349). Each is one
/// line of [`ascii_json`], after a label of callgate's own; the tool's
/// name, the server's text, is not repeated here.
fn schemas_shown(tool: &rmcp::model::Tool) -> String {
    let mut text = format!(
        "Its schemas, as its server lists them:\n\ninputSchema:\n{}",
        ascii_json(&*tool.input_schema)
    );
    if let Some(output) = &tool.output_schema {
        text.push_str(&format!("\n\noutputSchema:\n{}", ascii_json(&**output)));
    }
    text
}

/// `value` as compact JSON in ASCII: every character outside U+0020 to
/// U+007E is written as `\uXXXX`, a surrogate pair above U+FFFF (F2 of the
/// design review of #353). It shows all of a server's text and loses none,
/// with no control, invisible or bidi character left raw, and is at most
/// six times the compact JSON that `tool_schema_kb` bounds. JSON allows
/// such characters only inside strings, where the escape means the same.
fn ascii_json(value: &impl serde::Serialize) -> String {
    let compact = serde_json::to_string(value).unwrap_or_default();
    let mut out = String::with_capacity(compact.len());
    for c in compact.chars() {
        if (' '..='~').contains(&c) {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

/// A result with one text block.
fn text_result(text: String) -> CallToolResult {
    CallToolResult::success(vec![ContentBlock::text(text)])
}

/// What `call_tool` gives the model: the tool's result normalized
/// (TYP-003), a string as it is and anything else as JSON; a tool's error as
/// a DX-002 `tool_error`. The tool's message is redacted before each cut on
/// its way (#146); the whole answer is redacted again before it is sent.
/// The text is redacted before it is cut at `max` bytes, and `keep` keeps
/// the whole of it (DAT-002).
fn normalized(
    name: &str,
    result: &CallToolResult,
    secrets: &LoadedSecrets,
    max: usize,
    keep: Keep<'_>,
) -> Shaped {
    // Its `structuredContent` was vetted against the tool's output schema
    // as it came back (`Calls::vetted`, #347).
    match normalize_redacted(result, Some(secrets)) {
        // The value goes through the shared, number-aware redaction before
        // it becomes text, as a script's does (B1 of the architect's review
        // of #293); then the text pass, which finds a secret's digits as
        // written, before the cut (B1 of the review of #271).
        Normalized::Value(value) => {
            let text = match SecretValues::redact(secrets, &value) {
                Value::String(text) => text,
                value => value.to_string(),
            };
            text_answer(secrets.text(&text), max, keep)
        }
        Normalized::ToolError { message } => {
            Shaped::whole(error_result(&ModelError::with_outside_reason(
                ErrorCode::ToolError,
                format!("`{name}` reported an error."),
                &message,
                "Check the arguments against the tool's stub (`get_tool`), or try another tool.",
                Some(secrets),
            )))
        }
    }
}

/// A meta-tool's call, its arguments checked against the tool's closed
/// input schema (EXP-002). The model writes the arguments, so
/// [`MetaToolCall::parse`] runs before any meta-tool acts, and a mistake is
/// the DX-002 error the model gets (TRU-003 fuzzes it).
#[derive(Debug, Clone, PartialEq)]
pub enum MetaToolCall<'a> {
    /// `search_tools`.
    SearchTools {
        /// What to search for.
        query: &'a str,
        /// The servers to search; all when `None`.
        servers: Option<Vec<&'a str>>,
        /// How much to say of each hit.
        detail: Detail,
        /// At most how many hits.
        limit: usize,
    },
    /// `get_tool`.
    GetTool {
        /// The tool's `server.tool` name.
        name: &'a str,
    },
    /// `call_tool`.
    CallTool {
        /// The tool's `server.tool` name.
        tool: &'a str,
        /// Its arguments; `{}` when `None`.
        arguments: Option<&'a JsonObject>,
    },
    /// `execute_code`. It takes no conversation id: the client names the
    /// conversation, never the model (ruling 1 on #209).
    ExecuteCode {
        /// The script.
        code: &'a str,
    },
    /// `resume_run` (APP-006).
    ResumeRun {
        /// The run, as `execute_code`'s answer named it.
        run_id: Option<&'a str>,
    },
}

impl callgate_proto::UntrustedParser for MetaToolCall<'_> {}

impl<'a> MetaToolCall<'a> {
    /// The call of the meta-tool `tool` with `arguments`, or the error the
    /// model gets: `invalid_arguments` for arguments the tool's schema does
    /// not allow, and `unknown_tool` for a name that is no meta-tool.
    pub fn parse(tool: &str, arguments: &'a JsonObject) -> Result<Self, ModelError> {
        match tool {
            SEARCH_TOOLS => {
                let args = Args::of(
                    SEARCH_TOOLS,
                    arguments,
                    &["query", "servers", "detail", "limit"],
                )?;
                let query = args.string("query")?.ok_or_else(|| args.missing("query"))?;
                if query.chars().count() > MAX_QUERY_CHARS {
                    return Err(args.invalid(&format!(
                        "`query` must be at most {MAX_QUERY_CHARS} characters; say what the tool \
                         does in a few words."
                    )));
                }
                let servers = args.strings("servers")?;
                let detail = match args.string("detail")? {
                    None => Detail::Signature,
                    Some(text) => Detail::parse(text).ok_or_else(|| {
                        args.invalid("`detail` must be `name`, `signature` or `full`.")
                    })?,
                };
                // Above MAX_RESULTS, the catalog caps it (DIS-001).
                let limit = match arguments.get("limit") {
                    None => DEFAULT_LIMIT,
                    Some(value) => value
                        .as_u64()
                        .filter(|n| *n >= 1)
                        .ok_or_else(|| args.invalid("`limit` must be a positive integer."))?,
                };
                Ok(Self::SearchTools {
                    query,
                    servers,
                    detail,
                    limit: usize::try_from(limit).unwrap_or(MAX_RESULTS),
                })
            }
            GET_TOOL => {
                let args = Args::of(GET_TOOL, arguments, &["name", "language"])?;
                let name = args.string("name")?.ok_or_else(|| args.missing("name"))?;
                args.language()?;
                Ok(Self::GetTool { name })
            }
            CALL_TOOL => {
                let args = Args::of(CALL_TOOL, arguments, &["tool", "arguments"])?;
                let tool = args.string("tool")?.ok_or_else(|| args.missing("tool"))?;
                let arguments = match arguments.get("arguments") {
                    None => None,
                    Some(Value::Object(map)) => Some(map),
                    Some(_) => return Err(args.invalid("`arguments` must be an object.")),
                };
                Ok(Self::CallTool { tool, arguments })
            }
            EXECUTE_CODE => {
                let args = Args::of(EXECUTE_CODE, arguments, &["code", "language"])?;
                let code = args.string("code")?.ok_or_else(|| args.missing("code"))?;
                args.language()?;
                Ok(Self::ExecuteCode { code })
            }
            RESUME_RUN => {
                let args = Args::of(RESUME_RUN, arguments, &["run_id"])?;
                // With none, the conversation's runs are listed (#341).
                let run_id = args.string("run_id")?;
                Ok(Self::ResumeRun { run_id })
            }
            other => Err(unknown_tool(
                other,
                "In code mode, callgate offers only `search_tools`, `get_tool`, `call_tool` \
                 and `execute_code`.",
                "Call a server's tool through `call_tool`, or in a script with `execute_code`.",
            )),
        }
    }
}

/// A meta-tool's arguments, checked against its closed schema.
struct Args<'a> {
    tool: &'static str,
    map: &'a JsonObject,
}

impl<'a> Args<'a> {
    /// `map`, if it has no keys but `allowed`.
    fn of(tool: &'static str, map: &'a JsonObject, allowed: &[&str]) -> Result<Self, ModelError> {
        let args = Self { tool, map };
        if let Some(key) = map.keys().find(|key| !allowed.contains(&key.as_str())) {
            // Quoted whole or not at all: the answer is redacted only after,
            // and a cut before redaction could split a secret (#146). The
            // bound is on the escaped key, in bytes: escaping can make one
            // character ten bytes (#147 review).
            let escaped = format!("{key:?}");
            let key = if quotable(&escaped) {
                escaped
            } else {
                format!("of {} characters", key.chars().count())
            };
            return Err(args.invalid(&format!(
                "`{tool}` has no argument {key}; it takes {}.",
                allowed
                    .iter()
                    .map(|key| format!("`{key}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
        Ok(args)
    }

    fn invalid(&self, reason: &str) -> ModelError {
        ModelError::new(
            ErrorCode::InvalidArguments,
            format!("`{}` got arguments it cannot use.", self.tool),
            reason,
            "Call it again with arguments that match its input schema.",
        )
    }

    fn missing(&self, key: &str) -> ModelError {
        self.invalid(&format!("`{key}` is required."))
    }

    /// The string argument `key`, when given.
    fn string(&self, key: &str) -> Result<Option<&'a str>, ModelError> {
        match self.map.get(key) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text)),
            Some(_) => Err(self.invalid(&format!("`{key}` must be a string."))),
        }
    }

    /// The list-of-strings argument `key`, when given.
    fn strings(&self, key: &str) -> Result<Option<Vec<&'a str>>, ModelError> {
        match self.map.get(key) {
            None => Ok(None),
            Some(Value::Array(items)) => items
                .iter()
                .map(Value::as_str)
                .collect::<Option<Vec<_>>>()
                .map(Some)
                .ok_or_else(|| self.invalid(&format!("`{key}` must be a list of strings."))),
            Some(_) => Err(self.invalid(&format!("`{key}` must be a list of strings."))),
        }
    }

    /// `language`, which can only be `python` until the JavaScript tier
    /// (EXE-009).
    fn language(&self) -> Result<(), ModelError> {
        match self.string("language")? {
            None | Some("python") => Ok(()),
            Some(_) => Err(self.invalid("`language` must be `python`.")),
        }
    }
}

/// The four meta-tools, with their closed input schemas and the descriptions
/// that tell the model when to use each (EXP-008).
/// `resume_run` (APP-006; APP-005's criterion 5), listed with the four
/// meta-tools when runs can wait for a person: in code mode with an
/// approval channel configured. Its input is closed.
pub(crate) fn resume_run_tool() -> Tool {
    serde_json::from_value(json!({
        "name": RESUME_RUN,
        "description": "Continue a script that `execute_code` reported as waiting for a person's \
            approval (`approval_pending`). Call it with that answer's `run_id` once the user says \
            the request is answered. If it is still waiting, you get `approval_pending` again and \
            nothing is sent; this tool never approves anything. Once it is answered, the script runs on, \
            and you get what `execute_code` gives for a finished script; calls it made before \
            are not made again. Without a `run_id`, it lists this conversation's runs that wait \
            for approval or have a kept answer.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "run_id": {
                    "type": "string",
                    "description": "The run, as `execute_code`'s answer named it. Leave it out to list this conversation's runs."
                }
            },
            "additionalProperties": false
        }
    }))
    .expect("resume_run is a valid tool")
}

pub(crate) fn meta_tools() -> Vec<Tool> {
    [
        json!({
            "name": SEARCH_TOOLS,
            "description": "Find tools by what they do, across every connected server. Returns \
                the best matches, each as `server.tool` with its Python signature by default. \
                Use it first when you do not know a tool's exact name; then call the tool with \
                `call_tool` or from a script with `execute_code`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "maxLength": MAX_QUERY_CHARS,
                        "description": "What the tool should do, in a few words, such as `list open issues`."
                    },
                    "servers": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Search only these servers' tools."
                    },
                    "detail": {
                        "type": "string",
                        "enum": ["name", "signature", "full"],
                        "default": "signature",
                        "description": "`name`: `server.tool` only. `signature`: one line of Python per tool. `full`: each tool's whole stub with its types."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "default": DEFAULT_LIMIT,
                        "description": "The most tools to return; at most 50 are."
                    }
                },
                "required": ["query"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": GET_TOOL,
            "description": "Get one tool's Python stub: its parameters and their types, its \
                return type and its description. Use it before calling a tool whose \
                signature you have not seen.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "The tool, as `server.tool`."
                    },
                    "language": {
                        "type": "string",
                        "enum": ["python"],
                        "default": "python",
                        "description": "The stub's language."
                    }
                },
                "required": ["name"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": CALL_TOOL,
            "description": "Call one tool and get its result. Use it for a single call. For \
                loops, filtering, joining results or more than two calls, write a script \
                with `execute_code` instead: only what it prints comes back. Every call is \
                checked against the user's policy, and a refused call says why.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tool": {
                        "type": "string",
                        "description": "The tool, as `server.tool`."
                    },
                    "arguments": {
                        "type": "object",
                        "description": "The tool's arguments, as its stub names them."
                    }
                },
                "required": ["tool"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": EXECUTE_CODE,
            "description": "Run a Python script that calls tools as functions, \
                `server.tool(name=value)` (each server is a module; see `get_tool`), and \
                prints what you need. Use it for loops, filtering, joining results or more \
                than two calls: large results stay in the script, and only what it prints \
                comes back, with the run id and each call's status. Every call in the script \
                is checked against the user's policy. Independent calls can run at once: \
                `a, b = await asyncio.gather(svc.x(), svc.y())`, at most 64 together, each \
                call written inside `gather(...)`; a refused call raises at the `await` and \
                the others' results are lost (no `return_exceptions`). The clock is frozen at \
                the run's start.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "code": {
                        "type": "string",
                        "description": "The Python script."
                    },
                    "language": {
                        "type": "string",
                        "enum": ["python"],
                        "default": "python",
                        "description": "The script's language."
                    }
                },
                "required": ["code"],
                "additionalProperties": false
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    "output": {
                        "type": "string",
                        "description": "What the script printed, and its final value."
                    },
                    "run_id": {
                        "type": "string",
                        "description": "The run, for `resume_run` and the journal."
                    },
                    "calls": {
                        "type": "array",
                        "description": "Each tool call the script made, in order.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "seq": {"type": "integer"},
                                "tool": {"type": "string"},
                                "status": {"type": "string"},
                                "error_code": {"type": "string"}
                            },
                            "required": ["seq", "tool", "status"],
                            "additionalProperties": false
                        }
                    },
                    "truncated": {
                        "description": "`false`, or, when the output was cut at its limit, the \
                                        handle `callgate.read_output` reads the whole output \
                                        with (`null` if it could not be kept), its size and the \
                                        size shown, in bytes.",
                        "oneOf": [
                            {"const": false},
                            {
                                "type": "object",
                                "properties": {
                                    "handle": {"type": ["string", "null"]},
                                    "total_bytes": {"type": "integer"},
                                    "returned_bytes": {"type": "integer"}
                                },
                                "required": ["handle", "total_bytes", "returned_bytes"],
                                "additionalProperties": false
                            }
                        ]
                    }
                },
                "required": ["output", "run_id", "calls", "truncated"],
                "additionalProperties": false
            }
        }),
    ]
    .into_iter()
    .map(|wire| serde_json::from_value(wire).expect("the meta-tools are valid tools"))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// F2 of the design review of #353: `get_tool`'s schema block is
    /// compact JSON in ASCII. Every character outside U+0020 to U+007E is
    /// `\uXXXX`, a surrogate pair above U+FFFF, and the text parses back to
    /// the value it shows, on one line.
    #[test]
    fn typ_001_ascii_json_escapes_everything_outside_printable_ascii() {
        let text = "a\u{7f}b\u{85}c\u{200b}d\u{202e}e\u{e0041}f\"g\\h\ni\u{e9}";
        let value = json!({"description": text, text: {"enum": [text]}});
        let shown = ascii_json(&value);
        assert!(
            shown.chars().all(|c| (' '..='~').contains(&c)),
            "a raw character: {shown:?}"
        );
        for escaped in [
            "\\u007f",
            "\\u0085",
            "\\u200b",
            "\\u202e",
            "\\udb40\\udc41",
            "\\u00e9",
            "\\n",
        ] {
            assert!(shown.contains(escaped), "{escaped} is not in {shown}");
        }
        let back: Value = serde_json::from_str(&shown).expect("JSON");
        assert_eq!(back, value);
        assert!(!shown.contains('\n'));
    }

    #[test]
    fn exp_002_the_meta_tools_are_valid_tools() {
        let names: Vec<String> = meta_tools().iter().map(|t| t.name.to_string()).collect();
        assert_eq!(names, [SEARCH_TOOLS, GET_TOOL, CALL_TOOL, EXECUTE_CODE]);
    }

    #[test]
    fn exp_002_arguments_are_checked_against_the_closed_schema() {
        let map = |value: Value| value.as_object().cloned().expect("object");
        let extra = map(json!({"query": "x", "verbose": true}));
        let error = Args::of(SEARCH_TOOLS, &extra, &["query"])
            .err()
            .expect("an unknown key");
        assert_eq!(error.code(), ErrorCode::InvalidArguments);
        assert!(error.reason().contains("\"verbose\""), "{}", error.reason());

        let typed = map(json!({"query": 3}));
        let args = Args::of(SEARCH_TOOLS, &typed, &["query"]).expect("known keys");
        assert!(args.string("query").is_err());
        let servers = map(json!({"servers": ["a", 1]}));
        let args = Args::of(SEARCH_TOOLS, &servers, &["servers"]).expect("known keys");
        assert!(args.strings("servers").is_err());
    }

    /// #147 review: an unknown key is quoted whole, escaped, or not at all,
    /// so no cut of the error splits a short secret in it, whatever its
    /// escaping costs (`\u{10ffff}` is ten bytes).
    #[test]
    fn crd_003_an_unknown_key_is_quoted_whole_or_not_at_all() {
        const SECRET: &str = "s3cr3tK8";
        for fill in ["x", "\u{10ffff}", "\u{1}", "😀"] {
            for n in 0..200 {
                let key = format!("{}{SECRET}", fill.repeat(n));
                let map = json!({ key: true }).as_object().cloned().expect("object");
                let error = Args::of(EXECUTE_CODE, &map, &["code"])
                    .err()
                    .expect("an unknown key");
                for text in [error.text(), error.structured().to_string()] {
                    // What redaction, which matches whole values, leaves.
                    let redacted = text.replace(SECRET, "[REDACTED:k]");
                    let partial =
                        (0..=SECRET.len() - 4).any(|at| redacted.contains(&SECRET[at..at + 4]));
                    assert!(!partial, "{fill:?} × {n}: part of the secret: {redacted}");
                }
            }
        }
    }
}
