//! Passthrough mode (EXP-003): every downstream tool, unchanged, as
//! `<server>__<tool>`, and every call through the gate, as a run of its own
//! ([`Calls`]).

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use callgate_mcp::{CallContext, Surface};
use rmcp::ErrorData;
use rmcp::model::{CallToolRequestParams, CallToolResponse, CallToolResult, Tool};
use serde_json::Value;

use crate::approvals::{Replay, Resume};
use crate::calling::CallingMode;
use crate::calls::{
    Calls, Retried, Shaper, Ways, bare_name_next, code_mode_how, dispatch_error, not_allowed,
    not_listed, quarantined_tool, quotable, unknown_tool,
};
use crate::listing::Lookup;
use crate::outputs::{Outputs, Scope};
use crate::sizes::{Keep, Shaped, cut_blocks};
use crate::suspend::Taken;

/// What separates the server from the tool in a passthrough name.
pub(crate) const SEPARATOR: &str = "__";

/// The run mode of a passthrough call (#36).
const MODE: &str = "passthrough";

/// What to do instead of naming a tool that is not offered.
const NEXT: &str = "Use a tool from tools/list.";

/// What to do instead, in `hybrid`, of naming a tool `[expose] direct`
/// does not list (ruling 2 of the review of #248).
const NEXT_HYBRID: &str = "Call it with `call_tool` as `<server>.<tool>`, or from a script \
                           with `execute_code`; tools/list shows the direct tools.";

/// The passthrough surface.
#[derive(Clone)]
pub(crate) struct Passthrough {
    calls: Arc<Calls>,
    /// Whether it serves `hybrid`'s direct tools: only those `[expose]
    /// direct` names are listed (EXP-004).
    hybrid: bool,
    /// Where a cut result is kept in `hybrid`, which offers scripts to read
    /// it (DAT-002); `None` in passthrough, which keeps nothing.
    outputs: Option<Arc<Outputs>>,
}

impl fmt::Debug for Passthrough {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Passthrough")
            .field("calls", &self.calls)
            .finish()
    }
}

impl Passthrough {
    pub(crate) fn new(calls: Arc<Calls>) -> Self {
        Self {
            calls,
            hybrid: false,
            outputs: None,
        }
    }

    /// The direct tools of `hybrid` (EXP-004): only those `[expose] direct`
    /// names are listed. A result cut past `result_kb` is kept whole in
    /// `outputs`, the scripts' (DAT-002).
    pub(crate) fn hybrid(calls: Arc<Calls>, outputs: Arc<Outputs>) -> Self {
        Self {
            calls,
            hybrid: true,
            outputs: Some(outputs),
        }
    }
}

#[async_trait]
impl Surface for Passthrough {
    async fn activity(&self, from: &CallContext) {
        self.calls.conversation_activity(from).await;
    }

    async fn list_tools(&self) -> Result<Vec<Tool>, ErrorData> {
        let mut tools = Vec::new();
        for (server, listed) in self.calls.list_all().await {
            if let Ok(listed) = listed {
                // A code-only tool is in no direct listing (EXP-004).
                let modes = self.calls.modes();
                tools.extend(
                    listed
                        .into_iter()
                        .filter(|tool| {
                            modes.listed_directly(&format!("{server}.{}", tool.name), self.hybrid)
                        })
                        .map(|mut tool| {
                            tool.name = format!("{server}{SEPARATOR}{}", tool.name).into();
                            tool
                        }),
                );
            }
        }
        // Descriptions and schemas are the servers' (CRD-003).
        Ok(self.calls.secrets().tools(tools))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        from: &CallContext,
    ) -> Result<CallToolResponse, ErrorData> {
        // Whatever the answer, a loaded secret in it does not reach the
        // model; a call can wait for its client's approval (APP-005).
        let answer = match self.calls.approver() {
            Some(approver) => {
                let direct = self.clone();
                let retried = from.retry().map(|_| request.clone());
                // No call here is a script: a plan's `requestState` on it
                // is refused (criterion 8b of #397), and so is a script's.
                // A retry resumes the call's own stored run (A of the
                // review of #396), and only that (N7).
                crate::stack::boxed(|| {
                    approver.respond(
                        from,
                        None,
                        retried.as_ref(),
                        Some(self),
                        &*self.calls,
                        move |from| async move {
                            let answer =
                                crate::stack::boxed(|| direct.answer(request, &from)).await;
                            Ok(direct.calls.secrets().result(answer))
                        },
                    )
                })
                .await
            }
            None => {
                let answer = crate::stack::boxed(|| self.answer(request, from)).await;
                Ok(self.calls.secrets().result(answer).into())
            }
        };
        crate::approvals::terminal::write_held_if_asked(&self.calls).await;
        answer
    }
}

/// A `requestState` retry resumes the call's stored one-call run (#390; A
/// of the review of #396), with no worker; a script's state is refused.
/// The answer is redacted as every answer here is.
#[async_trait]
impl Resume for Passthrough {
    async fn refused(
        &self,
        run_id: &str,
        approval_id: &str,
        retried: &CallToolRequestParams,
    ) -> Option<CallToolResult> {
        let tool = retried
            .name
            .split_once(SEPARATOR)
            .map(|(server, tool)| format!("{server}.{tool}"));
        let arguments = Value::Object(retried.arguments.clone().unwrap_or_default());
        let retried = match tool.as_deref() {
            Some(tool) => Retried::Call(tool, &arguments),
            None => Retried::Other,
        };
        self.calls
            .retry_refused(run_id, approval_id, retried, false)
            .await
    }

    /// A one-call run waits on one request.
    async fn next_open(&self, _run_id: &str, _approval_id: &str) -> Option<String> {
        None
    }

    async fn own_end(
        &self,
        run_id: &str,
        approval_id: &str,
        from: &CallContext,
    ) -> Option<CallToolResult> {
        let answer = crate::script::own_end(&self.calls, run_id, approval_id, from).await?;
        Some(self.calls.secrets().result(answer))
    }

    async fn claim(&self, run_id: &str, approval_id: &str) -> Option<Replay> {
        let suspensions = Arc::clone(self.calls.suspensions()?);
        // A run task from before the claim to the call's end, as a script's
        // resume holds one (code.rs): `serve`'s stop waits for it. None
        // begins once the stop has begun, and nothing is claimed then (item
        // 2 of the architect's read of #396 at `e838de3c`).
        let task = self.calls.run_tasks().begin(Some(run_id));
        let claimed = self
            .calls
            .claim_call(&suspensions, run_id, approval_id, task.is_none())
            .await?;
        let direct = self.clone();
        Some(Box::new(move |from: CallContext| {
            Box::pin(async move {
                let _task = task;
                let answer = match claimed {
                    Ok(Taken { row, claimer, .. }) => {
                        if let Some(waits) = from.stored_waits() {
                            waits.set_has_run(true);
                        }
                        let answer = crate::stack::boxed(|| {
                            direct
                                .calls
                                .send_claimed(&suspensions, row, &from, None, &direct)
                        })
                        .await;
                        drop(claimer);
                        answer
                    }
                    Err(answer) => answer,
                };
                direct.calls.secrets().result(answer)
            })
        }))
    }
}

/// How a direct tool's bare-name hint names a tool (A-1 of the delta read
/// of #251): a hint names only a way that works from where it is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hint {
    /// By its direct name, `server__tool`: a tool that can be called
    /// directly, and in `hybrid` one `[expose] direct` lists.
    Direct,
    /// As code mode names it, `server.tool`, with `call_tool`, from a
    /// script or either: in `hybrid` only, which offers both, a tool with
    /// no direct name there.
    CodeMode(Ways),
}

impl Passthrough {
    /// How each of `offering`'s servers' tool `bare` is hinted, in order:
    /// by its direct name where that name works, else, in `hybrid`, as
    /// code mode names it. Passthrough offers no scripts, so its offering
    /// holds only tools that can be called directly, each by its name.
    fn hints(&self, offering: Vec<(String, Ways)>, bare: &str) -> Vec<(String, Hint)> {
        let modes = self.calls.modes();
        offering
            .into_iter()
            .filter_map(|(server, ways)| {
                let named = !self.hybrid || modes.named_direct(&format!("{server}.{bare}"));
                let hint = if ways.direct && named {
                    Hint::Direct
                } else if self.hybrid {
                    Hint::CodeMode(ways)
                } else {
                    return None;
                };
                Some((server, hint))
            })
            .collect()
    }

    /// The answer to one call, before redaction.
    async fn answer(&self, request: CallToolRequestParams, from: &CallContext) -> CallToolResult {
        let name = request.name.as_ref();
        let arguments = Value::Object(request.arguments.clone().unwrap_or_default());
        let calls = &self.calls;
        let Some((server, tool)) = name
            .split_once(SEPARATOR)
            .filter(|(server, tool)| !server.is_empty() && !tool.is_empty())
        else {
            // A bare tool name names the call it meant (the comments on
            // #228), by a way that works from here only (A-1 of the delta
            // read of #251).
            let hints = self.hints(calls.offering(name).await, name);
            let next = bare_name_next(
                name,
                &hints,
                |server, tool, hint| match hint {
                    Hint::Direct => format!("{server}{SEPARATOR}{tool}"),
                    Hint::CodeMode(_) => format!("{server}.{tool}"),
                },
                |hint| match hint {
                    Hint::Direct => "",
                    Hint::CodeMode(ways) => code_mode_how(ways),
                },
            );
            let error = unknown_tool(
                name,
                "Passthrough tool names have the form `<server>__<tool>`.",
                next.as_deref().unwrap_or(NEXT),
            );
            return calls.reject(MODE, name, arguments, &error, from).await;
        };
        if let Some(why) = calls.excluded(server) {
            // `[servers]` excludes it (CON-006): never started, nothing sent.
            let error = not_allowed(name, server, why);
            return calls.reject(MODE, name, arguments, &error, from).await;
        }
        if !calls.servers().iter().any(|known| known == server) {
            // The model's own name, quoted only when it is whole (#147 review).
            let reason = if quotable(name) {
                format!("No server is named `{server}`.")
            } else {
                "No server has that name.".to_owned()
            };
            let error = unknown_tool(name, &reason, NEXT);
            return calls.reject(MODE, name, arguments, &error, from).await;
        }
        // Ruling 2 of the review of #248: in `hybrid`, a direct name that
        // `[expose] direct` does not list is unknown, whatever the server
        // offers, so tools/list is the whole set of direct names. A
        // code-only tool goes on, for `Calls::call` to refuse with
        // `not_callable_directly`, which points to `execute_code`.
        let full = format!("{server}.{tool}");
        if self.hybrid
            && !calls.modes().named_direct(&full)
            && calls.mode(&full) != CallingMode::CodeOnly
        {
            let error = unknown_tool(
                name,
                "In hybrid mode only the tools `[expose] direct` names are called by their \
                 direct name.",
                NEXT_HYBRID,
            );
            return calls.reject(MODE, name, arguments, &error, from).await;
        }
        let (found, listed_at) = match crate::stack::boxed(|| calls.lookup(server, tool)).await {
            Ok(Lookup::Offered(found, epoch)) => (found, epoch),
            Ok(Lookup::Quarantined(changed)) => {
                let error = quarantined_tool(server, tool, &changed);
                return calls.reject(MODE, name, arguments, &error, from).await;
            }
            Ok(Lookup::NotListed) => {
                let error = unknown_tool(name, &not_listed(name, server, tool), NEXT);
                return calls.reject(MODE, name, arguments, &error, from).await;
            }
            Err(error) => {
                tracing::warn!(server = %server, error = %error, "passthrough: cannot list tools");
                let error = dispatch_error(name, &error);
                return calls.reject(MODE, name, arguments, &error, from).await;
            }
        };
        // EXP-004: `Calls::call` refuses a code-only tool before the gate,
        // journaled under the tool's own name, nothing sent. Only a tool the
        // server lists gets there, so a name made up under a code-only
        // pattern stays `unknown_tool`.
        // The result goes back unchanged within `result_kb`, and so does the
        // server's progress, when the client asked for it (decision on #19).
        // Past it, the result is redacted, then cut block by block; only
        // `hybrid`, which offers scripts, keeps the whole (DAT-002).
        crate::stack::boxed(|| {
            calls.run(
                MODE,
                name,
                server,
                (&found, Some(listed_at)),
                arguments,
                from,
                from.progress(),
                self,
            )
        })
        .await
    }
}

/// A call's result as passthrough gives it: unchanged within `result_kb`;
/// past it, redacted, then cut block by block; only `hybrid`, which offers
/// scripts, keeps the whole (DAT-002). A tool with an output schema gets
/// its structured content (D1 of the review of #271). A stored one-call
/// run's result is given so when the same call resumes it (#390).
impl Shaper for Passthrough {
    fn shape(
        &self,
        calls: &Calls,
        run_id: &str,
        _name: &str,
        tool: &Tool,
        result: CallToolResult,
        from: &CallContext,
    ) -> Shaped {
        let outputs = self.outputs.as_deref();
        let scope = Scope::of(from);
        // A kept result carries its run's taint, this call's labels, and its
        // conversation's floor, to a script that reads it (GAT-004; #332).
        let taint = calls.output_why(run_id);
        let keep = outputs.map(|outputs| -> Keep<'_> {
            Box::new(move |text| outputs.store(scope, run_id, text, &taint))
        });
        cut_blocks(
            calls.secrets().result(result),
            calls.size_limits().result_bytes(),
            keep,
            tool.output_schema.is_some(),
        )
    }

    /// Passthrough offers no `resume_run`, so the same call resumes a
    /// stored one; `hybrid` offers it with code mode's meta-tools.
    fn offers_resume_run(&self) -> bool {
        self.hybrid
    }
}

/// `hybrid` (EXP-004; interface.md, "Modes"): code mode's meta-tools, and
/// the tools `[expose] direct` names as `server__tool`. A call to a
/// meta-tool goes to code mode, any other to the direct tools.
pub(crate) struct Hybrid {
    code: crate::code::CodeMode,
    direct: Passthrough,
}

impl fmt::Debug for Hybrid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hybrid")
            .field("direct", &self.direct)
            .finish_non_exhaustive()
    }
}

impl Hybrid {
    pub(crate) fn new(code: crate::code::CodeMode, direct: Passthrough) -> Self {
        Self { code, direct }
    }
}

#[async_trait]
impl Surface for Hybrid {
    fn instructions(&self) -> Option<&str> {
        self.code.instructions()
    }

    /// Both halves share one set of calls, so one report is enough.
    async fn activity(&self, from: &CallContext) {
        self.direct.activity(from).await;
    }

    async fn list_tools(&self) -> Result<Vec<Tool>, ErrorData> {
        let mut tools = self.code.list_tools().await?;
        tools.extend(self.direct.list_tools().await?);
        Ok(tools)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        from: &CallContext,
    ) -> Result<CallToolResponse, ErrorData> {
        if crate::code::is_meta_tool(request.name.as_ref()) {
            self.code.call_tool(request, from).await
        } else {
            self.direct.call_tool(request, from).await
        }
    }

    fn tool(&self, name: &str) -> Option<Tool> {
        self.code.tool(name)
    }
}
