//! The dispatcher: the only path from callgate to a downstream server
//! (data.md, "Dispatcher"; overview.md, "The central invariant").

use std::collections::HashMap;
use std::ffi::OsString;
use std::fmt;

use callgate_gate::{Call, Permit, args_hash};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ClientCapabilities, ClientConfig,
    Implementation, ProtocolVersion, Tool,
};
use rmcp::service::{
    ClientCacheConfig, ClientInitializeError, ClientLifecycleMode, ClientServiceExt, Peer,
    RoleClient, RunningService, ServiceError,
};
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use rmcp::transport::{StreamableHttpClientTransport, TokioChildProcess};
use serde_json::Value;
use tokio::sync::Mutex;

use crate::error::DispatchError;
use crate::server::{ServerConfig, Transport, is_server_name};

/// The environment variables a stdio server inherits from callgate, when
/// they are set. Everything else is withheld, so one server never sees
/// another's credentials or callgate's own; a server gets more only through
/// [`ServerConfig::env`]. The lists are the MCP SDKs' defaults.
pub const INHERITED_ENV: &[&str] = if cfg!(windows) {
    &[
        "APPDATA",
        "HOMEDRIVE",
        "HOMEPATH",
        "LOCALAPPDATA",
        "PATH",
        "PROCESSOR_ARCHITECTURE",
        "SYSTEMDRIVE",
        "SYSTEMROOT",
        "TEMP",
        "USERNAME",
        "USERPROFILE",
        "PROGRAMFILES",
    ]
} else {
    &["HOME", "LOGNAME", "PATH", "SHELL", "TERM", "USER"]
};

/// Longest server-supplied error text kept in a [`DispatchError`]; the rest
/// is cut, so a server cannot flood the model with an error message.
const MAX_SERVER_MESSAGE_CHARS: usize = 500;

/// A running MCP client for one server.
type Client = RunningService<RoleClient, ClientConfig>;

/// Sends permitted tool calls to downstream servers, and lists their tools.
///
/// Servers start on first use: a stdio server's process is spawned, an HTTP
/// server's connection opened, and the protocol generation found by probing
/// with `server/discover` and falling back to a 2025-era `initialize`
/// session. A connection that has closed is replaced on its next use.
pub struct Dispatcher {
    servers: HashMap<String, Server>,
}

struct Server {
    config: ServerConfig,
    /// The client, once started. Held across a start, so concurrent first
    /// uses start the server once.
    client: Mutex<Option<Client>>,
}

impl fmt::Debug for Dispatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut names: Vec<&str> = self.servers.keys().map(String::as_str).collect();
        names.sort_unstable();
        f.debug_struct("Dispatcher")
            .field("servers", &names)
            .finish()
    }
}

impl Dispatcher {
    /// A dispatcher for `servers`. Starts nothing. Refuses (`invalid_config`)
    /// a server name that is not letters, digits, `_` and `-`, a name used
    /// twice, an HTTP URL that is not `http://` or `https://`, an empty
    /// command, and `args` or `env` on an HTTP server.
    pub fn new(servers: Vec<ServerConfig>) -> Result<Self, DispatchError> {
        let mut map = HashMap::with_capacity(servers.len());
        for config in servers {
            validate(&config)?;
            if map.contains_key(&config.name) {
                return Err(invalid_config(&config.name, "two servers have this name"));
            }
            map.insert(
                config.name.clone(),
                Server {
                    config,
                    client: Mutex::new(None),
                },
            );
        }
        Ok(Self { servers: map })
    }

    /// Every tool `server` offers, following pagination. Listing is not a
    /// tool call, so it needs no permit.
    pub async fn list_tools(&self, server: &str) -> Result<Vec<Tool>, DispatchError> {
        let server = self.server(server)?;
        let peer = server.peer().await?;
        peer.list_all_tools()
            .await
            .map_err(|error| service_error(server.name(), error))
    }

    /// Sends `call` (`<server>.<tool>`) downstream. The permit is consumed:
    /// one permit, one call. A call for another tool than the permit's
    /// (`tool_mismatch`), or with other arguments (`args_mismatch`), is
    /// refused before anything leaves the process. A tool that reports an error (`isError: true`)
    /// is an `Ok` result.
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

        let peer = server.peer().await?;
        let mut params = CallToolRequestParams::new(tool.to_owned());
        if let Some(arguments) = arguments {
            params = params.with_arguments(arguments);
        }
        match peer.call_tool_once(params).await {
            Ok(CallToolResponse::Complete(result)) => Ok(result),
            Ok(CallToolResponse::InputRequired(_)) => Err(unsupported_response(
                server_name,
                "the server asked for input during the call",
            )),
            Ok(CallToolResponse::Task(_)) => Err(unsupported_response(
                server_name,
                "the server answered with a task to poll",
            )),
            Ok(_) => Err(unsupported_response(
                server_name,
                "the server answered with a response kind callgate does not know",
            )),
            Err(error) => Err(service_error(server_name, error)),
        }
    }

    /// Stops every started server: closes connections and ends stdio
    /// processes (killed if they do not exit after their stdin closes).
    pub async fn shutdown(&self) {
        let mut stopping = tokio::task::JoinSet::new();
        for server in self.servers.values() {
            if let Some(client) = server.client.lock().await.take() {
                stopping.spawn(client.cancel());
            }
        }
        while stopping.join_next().await.is_some() {}
    }

    fn server(&self, name: &str) -> Result<&Server, DispatchError> {
        self.servers.get(name).ok_or_else(|| {
            DispatchError::new("unknown_server", Some(name), "no server has this name")
        })
    }
}

impl Server {
    fn name(&self) -> &str {
        &self.config.name
    }

    /// A handle for requests, starting the server first if it is not running.
    async fn peer(&self) -> Result<Peer<RoleClient>, DispatchError> {
        let mut client = self.client.lock().await;
        // `is_closed` covers cancellation only; a service loop that ended
        // because the transport closed (a stdio process exited) shows as a
        // closed transport.
        if let Some(running) = client.as_ref()
            && !running.is_closed()
            && !running.peer().is_transport_closed()
        {
            return Ok(running.peer().clone());
        }
        if let Some(closed) = client.take() {
            // Its transport is gone; cancelling reaps a stdio child.
            tokio::spawn(closed.cancel());
        }
        let running = connect(&self.config).await?;
        let peer = running.peer().clone();
        *client = Some(running);
        Ok(peer)
    }
}

/// Starts `config`'s server and sets up the MCP lifecycle.
async fn connect(config: &ServerConfig) -> Result<Client, DispatchError> {
    let name = config.name.as_str();
    let started = match &config.transport {
        Transport::Stdio { command, args, env } => {
            let mut process = tokio::process::Command::new(command);
            process
                .args(args)
                .env_clear()
                .envs(inherited_env())
                .envs(env.iter().map(|(key, value)| (key, value)))
                .kill_on_drop(true);
            let transport = TokioChildProcess::new(process).map_err(|error| {
                unavailable(
                    name,
                    format!("could not start `{}`: {error}", command.display()),
                )
            })?;
            client_config()
                .serve_with_lifecycle(transport, lifecycle())
                .await
        }
        Transport::Http { url } => {
            let transport = StreamableHttpClientTransport::from_config(
                StreamableHttpClientTransportConfig::with_uri(url.as_str()),
            );
            client_config()
                .serve_with_lifecycle(transport, lifecycle())
                .await
        }
    };
    let running = started.map_err(|error| init_error(name, error))?;
    // rmcp caches listings and serves stale ones on error; the catalog has
    // its own cache (CON-005), so the dispatcher always asks the server.
    running
        .peer()
        .set_response_cache_config(ClientCacheConfig::disabled())
        .await;
    Ok(running)
}

/// Probe with `server/discover` (2026-07-28); a server that refuses it gets
/// a 2025-11-25 `initialize` session (data.md, "Downstream connections").
fn lifecycle() -> ClientLifecycleMode {
    ClientLifecycleMode::Auto {
        preferred_versions: vec![ProtocolVersion::V_2026_07_28],
        legacy_version: Some(ProtocolVersion::V_2025_11_25),
    }
}

/// callgate as an MCP client: no client capabilities (no sampling, roots or
/// elicitation are offered to downstream servers).
fn client_config() -> ClientConfig {
    ClientConfig::new(
        ClientCapabilities::default(),
        Implementation::new("callgate", env!("CARGO_PKG_VERSION")),
    )
}

/// The [`INHERITED_ENV`] variables that are set, without shell functions
/// (values starting with `()`).
fn inherited_env() -> impl Iterator<Item = (&'static str, OsString)> {
    INHERITED_ENV.iter().filter_map(|&name| {
        let value = std::env::var_os(name)?;
        (!value.as_encoded_bytes().starts_with(b"()")).then_some((name, value))
    })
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

fn service_error(server: &str, error: ServiceError) -> DispatchError {
    match error {
        ServiceError::McpError(data) => DispatchError::new(
            "protocol_error",
            Some(server),
            format!(
                "the server answered with error {}: {}",
                data.code.0,
                bounded(&data.message)
            ),
        ),
        ServiceError::TransportSend(error) => {
            unavailable(server, format!("could not send the request: {error}"))
        }
        ServiceError::TransportClosed => unavailable(server, "the connection closed"),
        ServiceError::Cancelled { .. } => unavailable(server, "the connection was shut down"),
        ServiceError::Timeout { timeout } => DispatchError::new(
            "timeout",
            Some(server),
            format!("no answer within {} ms", timeout.as_millis()),
        ),
        other => DispatchError::new("protocol_error", Some(server), bounded(&other.to_string())),
    }
}

fn init_error(server: &str, error: ClientInitializeError) -> DispatchError {
    match error {
        ClientInitializeError::TransportError { .. }
        | ClientInitializeError::ConnectionClosed(_)
        | ClientInitializeError::Cancelled => unavailable(
            server,
            format!("could not connect: {}", bounded(&error.to_string())),
        ),
        other => DispatchError::new(
            "protocol_error",
            Some(server),
            format!(
                "could not set up the MCP session: {}",
                bounded(&other.to_string())
            ),
        ),
    }
}

fn invalid_config(server: &str, message: impl Into<String>) -> DispatchError {
    DispatchError::new("invalid_config", Some(server), message)
}

fn unavailable(server: &str, message: impl Into<String>) -> DispatchError {
    DispatchError::new("server_unavailable", Some(server), message)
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

/// `text`, cut at [`MAX_SERVER_MESSAGE_CHARS`].
fn bounded(text: &str) -> String {
    match text.char_indices().nth(MAX_SERVER_MESSAGE_CHARS) {
        Some((cut, _)) => format!("{}…", &text[..cut]),
        None => text.to_owned(),
    }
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
