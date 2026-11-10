//! Passthrough mode (EXP-003): every downstream tool, unchanged, as
//! `<server>__<tool>`, and every call through the gate, as a run of its own
//! ([`Calls`]).

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use callgate_mcp::{CallContext, Surface};
use rmcp::ErrorData;
use rmcp::model::{CallToolRequestParams, CallToolResult, Tool};
use serde_json::Value;

use crate::calls::{
    Calls, dispatch_error, not_allowed, not_listed, quarantined_tool, quotable, unknown_tool,
};
use crate::listing::Lookup;

/// What separates the server from the tool in a passthrough name.
pub(crate) const SEPARATOR: &str = "__";

/// The run mode of a passthrough call (#36).
const MODE: &str = "passthrough";

/// What to do instead of naming a tool that is not offered.
const NEXT: &str = "Use a tool from tools/list.";

/// The passthrough surface.
pub(crate) struct Passthrough {
    calls: Arc<Calls>,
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
        Self { calls }
    }
}

#[async_trait]
impl Surface for Passthrough {
    async fn list_tools(&self) -> Result<Vec<Tool>, ErrorData> {
        let mut tools = Vec::new();
        for (server, listed) in self.calls.list_all().await {
            if let Ok(listed) = listed {
                tools.extend(listed.into_iter().map(|mut tool| {
                    tool.name = format!("{server}{SEPARATOR}{}", tool.name).into();
                    tool
                }));
            }
        }
        // Descriptions and schemas are the servers' (CRD-003).
        Ok(self.calls.secrets().tools(tools))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        from: &CallContext,
    ) -> Result<CallToolResult, ErrorData> {
        // Whatever the answer, a loaded secret in it does not reach the model.
        let answer = self.answer(request, from).await;
        Ok(self.calls.secrets().result(answer))
    }
}

impl Passthrough {
    /// The answer to one call, before redaction.
    async fn answer(&self, request: CallToolRequestParams, from: &CallContext) -> CallToolResult {
        let name = request.name.as_ref();
        let arguments = Value::Object(request.arguments.clone().unwrap_or_default());
        let calls = &self.calls;
        let Some((server, tool)) = name
            .split_once(SEPARATOR)
            .filter(|(server, tool)| !server.is_empty() && !tool.is_empty())
        else {
            let error = unknown_tool(
                name,
                "Passthrough tool names have the form `<server>__<tool>`.",
                NEXT,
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
        let found = match calls.lookup(server, tool).await {
            Ok(Lookup::Offered(found)) => found,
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
        // The result goes back unchanged, and so does the server's progress,
        // when the client asked for it (decision on #19).
        calls
            .run(
                MODE,
                name,
                server,
                &found,
                arguments,
                from,
                from.progress(),
                |result| result,
            )
            .await
    }
}
