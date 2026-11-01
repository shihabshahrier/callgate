//! The dispatcher: the only path from callgate to a downstream server
//! (data.md, "Dispatcher"; overview.md, "The central invariant").

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use callgate_gate::{Call, Permit, args_hash};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, PaginatedRequestParams, Tool,
};
use rmcp::service::ServiceError;
use serde_json::Value;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::connection::{Health, Server};
use crate::error::{DispatchError, service_error, timed_out};
use crate::server::{ServerConfig, Transport, is_server_name};

/// How often started stdio servers are health-checked, unless
/// [`Dispatcher::with_health_interval`] says otherwise.
const DEFAULT_HEALTH_INTERVAL: Duration = Duration::from_secs(30);
/// The shortest health-check interval, so a check loop never spins.
const MIN_HEALTH_INTERVAL: Duration = Duration::from_millis(10);
/// Most `tools/list` pages read from one server; a server that keeps
/// returning a cursor is cut off instead of read for ever.
const MAX_TOOL_PAGES: usize = 100;

/// Sends permitted tool calls to downstream servers, and lists their tools.
///
/// Servers start on first use: a stdio server's process is spawned, an HTTP
/// server's connection opened, and the protocol generation found by probing
/// with `server/discover` and falling back to a 2025-era `initialize`
/// session. A connection that has closed is replaced on its next use; a stdio
/// server that keeps exiting soon after it starts is held back for a while
/// instead. Each server has its own request timeout and concurrency limit,
/// and started stdio servers are health-checked in the background.
pub struct Dispatcher {
    inner: Arc<Inner>,
}

struct Inner {
    servers: HashMap<String, Server>,
    health_interval_ms: AtomicU64,
    health_checks_started: AtomicBool,
}

impl fmt::Debug for Dispatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut names: Vec<&str> = self.inner.servers.keys().map(String::as_str).collect();
        names.sort_unstable();
        f.debug_struct("Dispatcher")
            .field("servers", &names)
            .finish_non_exhaustive()
    }
}

impl Dispatcher {
    /// A dispatcher for `servers`. Starts nothing. Refuses (`invalid_config`)
    /// a server name that is not letters, digits, `_` and `-`, a name used
    /// twice, an HTTP URL that is not `http://` or `https://`, an empty
    /// command, `args` or `env` on an HTTP server, a zero timeout, and a
    /// concurrency of zero.
    pub fn new(servers: Vec<ServerConfig>) -> Result<Self, DispatchError> {
        let mut map = HashMap::with_capacity(servers.len());
        for config in servers {
            validate(&config)?;
            if map.contains_key(&config.name) {
                return Err(invalid_config(&config.name, "two servers have this name"));
            }
            map.insert(config.name.clone(), Server::new(config));
        }
        Ok(Self {
            inner: Arc::new(Inner {
                servers: map,
                health_interval_ms: AtomicU64::new(millis(DEFAULT_HEALTH_INTERVAL)),
                health_checks_started: AtomicBool::new(false),
            }),
        })
    }

    /// How often started stdio servers are health-checked (default 30 s, at
    /// least 10 ms). A server that does not answer is stopped, and the next
    /// request starts it again.
    pub fn with_health_interval(self, interval: Duration) -> Self {
        let interval = interval.max(MIN_HEALTH_INTERVAL);
        self.inner
            .health_interval_ms
            .store(millis(interval), Ordering::Relaxed);
        self
    }

    /// Every tool `server` offers, following pagination. Listing is not a
    /// tool call, so it needs no permit. Each page is one request, bounded by
    /// the server's timeout.
    pub async fn list_tools(&self, server: &str) -> Result<Vec<Tool>, DispatchError> {
        let server = self.server(server)?;
        let lease = self.lease(server).await?;
        let mut tools = Vec::new();
        let mut cursor = None;
        for _ in 0..MAX_TOOL_PAGES {
            let params = cursor
                .take()
                .map(|cursor| PaginatedRequestParams::default().with_cursor(Some(cursor)));
            let page = request(server, lease.peer.list_tools(params)).await?;
            tools.extend(page.tools);
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => return Ok(tools),
            }
        }
        Err(DispatchError::new(
            "protocol_error",
            Some(server.name()),
            format!("the tool list goes on past {MAX_TOOL_PAGES} pages"),
        ))
    }

    /// Sends `call` (`<server>.<tool>`) downstream. The permit is consumed:
    /// one permit, one call. A call for another tool than the permit's
    /// (`tool_mismatch`), or with other arguments (`args_mismatch`), is
    /// refused before anything leaves the process. A tool that reports an error (`isError: true`)
    /// is an `Ok` result. A call whose server dies under it fails
    /// (`server_unavailable`) and is not sent again: its outcome is unknown.
    pub async fn call(&self, permit: Permit, call: Call) -> Result<CallToolResult, DispatchError> {
        // data.md, "Dispatcher", step 1: the call must be the permitted one,
        // the same tool (#30) with the same arguments.
        let server = call.tool().split_once('.').map(|(server, _)| server);
        if permit.tool() != call.tool() {
            return Err(DispatchError::new(
                "tool_mismatch",
                server,
                format!(
                    "the permit was issued for `{}`, not for `{}`",
                    permit.tool(),
                    call.tool()
                ),
            ));
        }
        if args_hash(call.args()) != *permit.args_hash() {
            return Err(DispatchError::new(
                "args_mismatch",
                server,
                format!(
                    "the arguments of `{}` are not the ones its permit was issued for",
                    call.tool()
                ),
            ));
        }
        let (server_name, tool) = split_tool(call.tool())?;
        let server = self.server(server_name)?;
        let arguments = match call.args() {
            Value::Object(arguments) => Some(arguments.clone()),
            Value::Null => None,
            other => {
                return Err(DispatchError::new(
                    "invalid_arguments",
                    Some(server_name),
                    format!(
                        "the arguments of `{}` must be a JSON object, not {}",
                        call.tool(),
                        json_kind(other)
                    ),
                ));
            }
        };

        let lease = self.lease(server).await?;
        let mut params = CallToolRequestParams::new(tool.to_owned());
        if let Some(arguments) = arguments {
            params = params.with_arguments(arguments);
        }
        // Dropping the request on a timeout sends `notifications/cancelled`.
        match request(server, lease.peer.call_tool_once(params)).await? {
            CallToolResponse::Complete(result) => Ok(result),
            CallToolResponse::InputRequired(_) => Err(unsupported_response(
                server_name,
                "the server asked for input during the call",
            )),
            CallToolResponse::Task(_) => Err(unsupported_response(
                server_name,
                "the server answered with a task to poll",
            )),
            _ => Err(unsupported_response(
                server_name,
                "the server answered with a response kind callgate does not know",
            )),
        }
    }

    /// Checks `server` now: `ping` on a 2025-era connection, `server/discover`
    /// on a 2026-07-28 one, bounded by the server's timeout. A server that
    /// does not answer is stopped, and the next request starts it again. A
    /// server that was never started is reported as such, and not started.
    pub async fn health(&self, server: &str) -> Result<Health, DispatchError> {
        Ok(self.server(server)?.health().await)
    }

    /// Stops every started server: closes connections and ends stdio
    /// processes (killed if they do not exit after their stdin closes).
    pub async fn shutdown(&self) {
        let mut stopping = JoinSet::new();
        for server in self.inner.servers.values() {
            if let Some(client) = server.take_for_shutdown().await {
                stopping.spawn(client.cancel());
            }
        }
        while stopping.join_next().await.is_some() {}
    }

    fn server(&self, name: &str) -> Result<&Server, DispatchError> {
        self.inner.servers.get(name).ok_or_else(|| {
            DispatchError::new("unknown_server", Some(name), "no server has this name")
        })
    }

    async fn lease<'s>(
        &self,
        server: &'s Server,
    ) -> Result<crate::connection::Lease<'s>, DispatchError> {
        let lease = server.lease().await?;
        self.start_health_checks();
        Ok(lease)
    }

    /// Starts the background health checks, once, when the first server
    /// starts (inside the runtime; `new` may run outside one).
    fn start_health_checks(&self) {
        if self
            .inner
            .health_checks_started
            .swap(true, Ordering::AcqRel)
        {
            return;
        }
        tokio::spawn(health_checks(Arc::downgrade(&self.inner)));
    }
}

/// Every interval, checks each running stdio server, until the dispatcher
/// is dropped.
async fn health_checks(inner: Weak<Inner>) {
    loop {
        let Some(interval) = inner
            .upgrade()
            .map(|inner| Duration::from_millis(inner.health_interval_ms.load(Ordering::Relaxed)))
        else {
            return;
        };
        tokio::time::sleep(interval).await;
        let Some(dispatcher) = inner.upgrade() else {
            return;
        };
        // In parallel, so one hung server does not delay the others' checks.
        let mut checks = JoinSet::new();
        for (name, server) in &dispatcher.servers {
            if server.is_stdio() && server.is_running().await {
                let dispatcher = Arc::clone(&dispatcher);
                let name = name.clone();
                checks.spawn(async move {
                    if let Some(server) = dispatcher.servers.get(&name) {
                        server.health().await;
                    }
                });
            }
        }
        drop(dispatcher);
        while checks.join_next().await.is_some() {}
    }
}

/// One request to `server`, bounded by its timeout.
async fn request<T>(
    server: &Server,
    request: impl Future<Output = Result<T, ServiceError>>,
) -> Result<T, DispatchError> {
    match tokio::time::timeout(server.timeout(), request).await {
        Ok(result) => result.map_err(|error| service_error(server.name(), error)),
        Err(_) => Err(timed_out(server.name(), server.timeout())),
    }
}

fn validate(config: &ServerConfig) -> Result<(), DispatchError> {
    let name = config.name.as_str();
    if !is_server_name(name) {
        return Err(invalid_config(
            name,
            "a server name uses letters, digits, `_` and `-`",
        ));
    }
    if let Some(setting) = config.stdio_only_setting {
        return Err(invalid_config(
            name,
            format!("`{setting}` applies to stdio servers, and this is an HTTP server"),
        ));
    }
    if config.timeout.is_zero() {
        return Err(invalid_config(name, "the timeout is zero"));
    }
    if !(1..=Semaphore::MAX_PERMITS).contains(&config.concurrency) {
        return Err(invalid_config(
            name,
            format!(
                "the concurrency is {}; it must be at least 1",
                config.concurrency
            ),
        ));
    }
    match &config.transport {
        Transport::Stdio { command, .. } if command.as_os_str().is_empty() => {
            Err(invalid_config(name, "the command is empty"))
        }
        Transport::Http { url } if !(url.starts_with("http://") || url.starts_with("https://")) => {
            Err(invalid_config(
                name,
                format!("`{url}` is not an `http://` or `https://` URL"),
            ))
        }
        _ => Ok(()),
    }
}

/// `<server>.<tool>`, split at the first `.` (server names have none).
fn split_tool(tool: &str) -> Result<(&str, &str), DispatchError> {
    match tool.split_once('.') {
        Some((server, name)) if !server.is_empty() && !name.is_empty() => Ok((server, name)),
        _ => Err(DispatchError::new(
            "unknown_server",
            None,
            format!("`{tool}` names no server: tools are called as `<server>.<tool>`"),
        )),
    }
}

fn invalid_config(server: &str, message: impl Into<String>) -> DispatchError {
    DispatchError::new("invalid_config", Some(server), message)
}

/// A response callgate cannot pass on yet: input requests and tasks reach
/// the client with the MCP front end's passthrough (EXP-003).
fn unsupported_response(server: &str, what: &str) -> DispatchError {
    DispatchError::new(
        "unsupported_response",
        Some(server),
        format!("{what}, which callgate does not pass through yet"),
    )
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn json_kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object",
    }
}
