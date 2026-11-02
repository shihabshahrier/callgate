//! The dispatcher: the only path from callgate to a downstream server
//! (data.md, "Dispatcher"; overview.md, "The central invariant").

use std::collections::HashMap;
use std::ffi::OsString;
use std::fmt;

use std::sync::Arc;

use callgate_gate::{Call, Permit, args_hash};
use callgate_secrets::{ExposeSecret, SecretName, SecretStore, SecretString};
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
    /// Where `secret:<name>` references in server settings are resolved.
    secrets: Option<Arc<dyn SecretStore>>,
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
            .field("secrets", &self.secrets.as_ref().map(|s| s.backend()))
            .finish()
    }
}

impl Dispatcher {
    /// A dispatcher for `servers`. Starts nothing. Refuses (`invalid_config`)
    /// a server name that is not letters, digits, `_` and `-`, a name used
    /// twice, an HTTP URL that is not `http://` or `https://`, an empty
    /// command, `args` or `env` on an HTTP server, `auth` on a stdio one, an
    /// `auth` that is not `secret:<name>`, `auth` over `http://` to a host
    /// that is not loopback (the token would travel in cleartext), and a
    /// `secret:` reference whose name is not a valid secret name.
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
        Ok(Self {
            servers: map,
            secrets: None,
        })
    }

    /// The store that resolves `secret:<name>` references in servers' `env`
    /// and `auth` (CRD-001), when a server starts. Without one, a server with
    /// such a reference fails to start.
    pub fn with_secrets(mut self, store: Arc<dyn SecretStore>) -> Self {
        self.secrets = Some(store);
        self
    }

    /// Every tool `server` offers, following pagination. Listing is not a
    /// tool call, so it needs no permit.
    pub async fn list_tools(&self, server: &str) -> Result<Vec<Tool>, DispatchError> {
        let server = self.server(server)?;
        let peer = server.peer(self.secrets.as_deref()).await?;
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

        let peer = server.peer(self.secrets.as_deref()).await?;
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
    async fn peer(
        &self,
        secrets: Option<&dyn SecretStore>,
    ) -> Result<Peer<RoleClient>, DispatchError> {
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
        let running = connect(&self.config, secrets).await?;
        let peer = running.peer().clone();
        *client = Some(running);
        Ok(peer)
    }
}

/// Starts `config`'s server and sets up the MCP lifecycle. `secret:`
/// references are resolved here, in this process only (#16).
async fn connect(
    config: &ServerConfig,
    secrets: Option<&dyn SecretStore>,
) -> Result<Client, DispatchError> {
    let name = config.name.as_str();
    let started = match &config.transport {
        Transport::Stdio { command, args, env } => {
            let mut process = tokio::process::Command::new(command);
            process
                .args(args)
                .env_clear()
                .envs(inherited_env())
                .kill_on_drop(true);
            for (key, value) in env {
                match value.strip_prefix(SECRET_PREFIX) {
                    Some(reference) => {
                        let secret = resolve(name, reference, secrets).await?;
                        process.env(key, secret.expose_secret());
                    }
                    None => {
                        process.env(key, value);
                    }
                }
            }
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
        Transport::Http { url, auth, headers } => {
            let mut transport_config = StreamableHttpClientTransportConfig::with_uri(url.as_str());
            for (header, reference) in headers {
                let reference = reference.strip_prefix(SECRET_PREFIX).unwrap_or(reference);
                let value = resolve(name, reference, secrets).await?;
                transport_config.custom_headers.insert(
                    header_name(name, header)?,
                    header_value(name, header, reference, &value)?,
                );
            }
            if let Some(reference) = auth.as_deref().and_then(|a| a.strip_prefix(SECRET_PREFIX)) {
                let token = resolve(name, reference, secrets).await?;
                // reqwest drops `Authorization` when a redirect goes to another
                // host, so a redirecting server cannot pass the token on. Keep
                // that in mind before swapping in another HTTP client.
                transport_config = transport_config.auth_header(token.expose_secret().to_owned());
            }
            let transport = StreamableHttpClientTransport::from_config(transport_config);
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
    if let Some(setting) = config.misplaced_setting {
        let applies = if matches!(setting, "auth" | "headers") {
            "HTTP servers, and this is a stdio server (give it the secret through `env`)"
        } else {
            "stdio servers, and this is an HTTP server"
        };
        return Err(invalid_config(
            name,
            format!("`{setting}` applies to {applies}"),
        ));
    }
    let references = match &config.transport {
        Transport::Stdio { env, .. } => env
            .iter()
            .filter_map(|(_, value)| value.strip_prefix(SECRET_PREFIX))
            .collect::<Vec<_>>(),
        Transport::Http { url, auth, headers } => {
            check_headers(name, headers, auth.is_some())?;
            if let Some(auth) = auth
                && !auth.starts_with(SECRET_PREFIX)
            {
                return Err(invalid_config(
                    name,
                    "`auth` takes `secret:<name>` (a bearer token from the secret store); \
                     OAuth arrives with CRD-004",
                ));
            }
            if auth.is_some() && cleartext_to_another_host(url) {
                return Err(invalid_config(
                    name,
                    "`auth` sends a bearer token; use `https://`, or `http://` only to a \
                     loopback address",
                ));
            }
            if !headers.is_empty() && cleartext_to_another_host(url) {
                return Err(invalid_config(
                    name,
                    "`headers` sends secrets; use `https://`, or `http://` only to a loopback \
                     address",
                ));
            }
            auth.iter()
                .chain(headers.iter().map(|(_, reference)| reference))
                .filter_map(|a| a.strip_prefix(SECRET_PREFIX))
                .collect()
        }
    };
    for reference in references {
        if let Err(error) = SecretName::parse(reference) {
            return Err(invalid_config(
                name,
                format!("`secret:{reference}`: {error}"),
            ));
        }
    }
    match &config.transport {
        Transport::Stdio { command, .. } if command.as_os_str().is_empty() => {
            Err(invalid_config(name, "the command is empty"))
        }
        Transport::Http { url, .. }
            if !(url.starts_with("http://") || url.starts_with("https://")) =>
        {
            Err(invalid_config(
                name,
                format!("`{url}` is not an `http://` or `https://` URL"),
            ))
        }
        _ => Ok(()),
    }
}

/// Headers that callgate or the MCP transport sets itself (#17), in lower case.
const RESERVED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "connection",
    "mcp-session-id",
    "mcp-protocol-version",
    "origin",
];

/// An HTTP server's `headers` (#17): HTTP-token names, compared without
/// case and given once; none that callgate or the transport sets; no
/// `Authorization` next to `auth`; each value a `secret:` reference. No
/// message repeats a value.
fn check_headers(
    server: &str,
    headers: &[(String, String)],
    has_auth: bool,
) -> Result<(), DispatchError> {
    let mut seen = Vec::new();
    for (header, reference) in headers {
        let lower = header.to_ascii_lowercase();
        if !is_http_token(header) {
            return Err(invalid_config(
                server,
                format!("{header:?} is not an HTTP header name"),
            ));
        }
        if RESERVED_HEADERS.contains(&lower.as_str()) {
            return Err(invalid_config(
                server,
                format!("`headers` cannot set `{header}`: callgate or the MCP transport sets it"),
            ));
        }
        if lower == "authorization" && has_auth {
            return Err(invalid_config(
                server,
                format!("`headers` sets `{header}`, which `auth` already sets"),
            ));
        }
        if seen.contains(&lower) {
            return Err(invalid_config(
                server,
                format!("`headers` sets `{lower}` twice (header names are compared without case)"),
            ));
        }
        if !reference.starts_with(SECRET_PREFIX) {
            return Err(invalid_config(
                server,
                format!("the header `{header}` takes `secret:<name>` (its value is a secret)"),
            ));
        }
        seen.push(lower);
    }
    Ok(())
}

/// An HTTP header name: a non-empty token (RFC 9110, section 5.6.2).
fn is_http_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c))
}

fn header_name(server: &str, header: &str) -> Result<http::HeaderName, DispatchError> {
    http::HeaderName::from_bytes(header.as_bytes())
        .map_err(|_| invalid_config(server, format!("{header:?} is not an HTTP header name")))
}

/// The resolved secret as a header value, marked sensitive so it is never
/// shown in logs or `Debug`.
fn header_value(
    server: &str,
    header: &str,
    reference: &str,
    value: &SecretString,
) -> Result<http::HeaderValue, DispatchError> {
    let mut value = http::HeaderValue::from_str(value.expose_secret()).map_err(|_| {
        invalid_config(
            server,
            format!(
                "the value of `secret:{reference}` cannot be sent as the header `{header}`: it \
                 holds a character HTTP headers do not allow, such as a line break"
            ),
        )
    })?;
    value.set_sensitive(true);
    Ok(value)
}

/// Whether `url` is `http://` to a host other than `localhost`, 127.0.0.0/8
/// or `::1`: anything sent there crosses the network unencrypted.
fn cleartext_to_another_host(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority.rsplit('@').next().unwrap_or_default();
    let host = match host_port.strip_prefix('[') {
        Some(bracketed) => bracketed.split(']').next().unwrap_or_default(),
        None => host_port.split(':').next().unwrap_or_default(),
    };
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback());
    !loopback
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

/// The prefix of a reference to a secret in a server setting.
const SECRET_PREFIX: &str = "secret:";

/// The value of secret `reference` from `secrets`. The error names the secret
/// and the store's backend, never a value; its code is the store's
/// (`secret_missing`, `value_too_short`, ...).
async fn resolve(
    server: &str,
    reference: &str,
    secrets: Option<&dyn SecretStore>,
) -> Result<SecretString, DispatchError> {
    let Some(store) = secrets else {
        return Err(DispatchError::new(
            "secret_missing",
            Some(server),
            format!(
                "it needs secret `{reference}`, and no secret store is configured to resolve it"
            ),
        ));
    };
    let name = SecretName::parse(reference)
        .map_err(|error| invalid_config(server, format!("`secret:{reference}`: {error}")))?;
    store.get(&name, None).await.map_err(|error| {
        DispatchError::new(
            error.code(),
            Some(server),
            format!("it needs a secret that is not available: {error}"),
        )
    })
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

#[cfg(test)]
mod tests {
    use callgate_secrets::EnvStore;
    use callgate_testkit::stdio::{START_METHOD, Scenario, StdioMock, env_digest};
    use serde_json::json;

    use super::*;

    const TOKEN: &str = "ghp-CANARY-spawn-0123";

    fn store() -> Arc<dyn SecretStore> {
        Arc::new(EnvStore::from_vars([(
            "CALLGATE_SECRET_GITHUB_READONLY".to_owned(),
            TOKEN.to_owned(),
        )]))
    }

    /// A stdio mock that records the digests of `vars` when it starts.
    fn recording(vars: &[&str]) -> StdioMock {
        let scenario =
            Scenario::from_json(&json!({"name": "github", "record_env": vars}).to_string())
                .expect("a valid scenario");
        StdioMock::new(&scenario)
    }

    /// #16: `secret:` in `env` is resolved from the store when the process
    /// starts; the process gets the value, the config and errors never do.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn con_001_secret_references_in_env_are_resolved_at_spawn() {
        let mock = recording(&["GITHUB_TOKEN", "PLAIN"]);
        let config = ServerConfig::stdio("github", mock.program())
            .args(mock.args())
            .env("GITHUB_TOKEN", "secret:github-readonly")
            .env("PLAIN", "not-a-secret");
        assert!(!format!("{config:?}").contains("CANARY"));
        let dispatcher = Dispatcher::new(vec![config])
            .expect("valid")
            .with_secrets(store());

        dispatcher.list_tools("github").await.expect("started");
        dispatcher.shutdown().await;

        let start = mock
            .requests()
            .into_iter()
            .find(|r| r.method == START_METHOD)
            .expect("the start record");
        let env = &start.params.expect("params")["env"];
        assert_eq!(env["GITHUB_TOKEN"], json!(env_digest(TOKEN)));
        assert_eq!(env["PLAIN"], json!(env_digest("not-a-secret")));
        assert!(!format!("{dispatcher:?}").contains("CANARY"));
    }

    /// #16: a missing secret fails the connection, naming the secret and the
    /// backend, never a value; the process is not started.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn con_001_a_missing_secret_fails_the_connection_naming_it() {
        let mock = recording(&[]);
        let config = ServerConfig::stdio("github", mock.program())
            .args(mock.args())
            .env("LINEAR_TOKEN", "secret:linear-token");
        let dispatcher = Dispatcher::new(vec![config])
            .expect("valid")
            .with_secrets(store());

        let error = dispatcher.list_tools("github").await.expect_err("missing");
        let text = error.to_string();

        assert_eq!(error.code(), "secret_missing");
        assert_eq!(error.server(), Some("github"));
        for needle in ["linear-token", "env", "CALLGATE_SECRET_LINEAR_TOKEN"] {
            assert!(text.contains(needle), "names {needle}: {text}");
        }
        assert!(!text.contains("CANARY"), "{text}");
        assert!(mock.pids().is_empty(), "started without its secret");

        let without_store = Dispatcher::new(vec![
            ServerConfig::stdio("github", mock.program()).env("T", "secret:github-readonly"),
        ])
        .expect("valid");
        let error = without_store
            .list_tools("github")
            .await
            .expect_err("no store");
        assert_eq!(error.code(), "secret_missing");
        assert!(error.to_string().contains("github-readonly"), "{error}");
    }

    #[test]
    fn con_001_secret_references_and_auth_are_checked_at_new() {
        let refused = |config: ServerConfig| {
            Dispatcher::new(vec![config])
                .expect_err("refused")
                .to_string()
        };
        let bad_name = refused(ServerConfig::stdio("s", "x").env("T", "secret:GitHub"));
        assert!(bad_name.contains("a-z0-9"), "{bad_name}");
        let literal_auth =
            refused(ServerConfig::http("h", "https://h.example/mcp").auth("ghp-literal"));
        assert!(literal_auth.contains("secret:<name>"), "{literal_auth}");
        let stdio_auth = refused(ServerConfig::stdio("s", "x").auth("secret:a-b"));
        assert!(
            stdio_auth.contains("`auth` applies to HTTP servers"),
            "{stdio_auth}"
        );
        Dispatcher::new(vec![
            ServerConfig::http("h", "https://h.example/mcp").auth("secret:shop-token"),
        ])
        .expect("an auth reference is valid");
    }

    /// #16 review: a bearer token never travels in cleartext.
    #[test]
    fn con_001_auth_needs_https_except_to_a_loopback_address() {
        for url in [
            "http://shop.example.com/mcp",
            "http://10.0.0.5/mcp",
            "http://user@shop.example.com:8080/mcp",
            "http://127.0.0.1.example.com/mcp",
        ] {
            let error = Dispatcher::new(vec![
                ServerConfig::http("shop", url).auth("secret:shop-token"),
            ])
            .expect_err(url)
            .to_string();
            assert!(error.contains("use `https://`"), "{url}: {error}");
            assert!(
                !error.contains("example"),
                "the message repeats the URL: {error}"
            );
        }
        for url in [
            "http://127.0.0.1:8080/mcp",
            "http://127.9.9.9/mcp",
            "http://[::1]:8080/mcp",
            "http://localhost:8080/mcp",
            "http://LOCALHOST/mcp",
            "https://shop.example.com/mcp",
        ] {
            Dispatcher::new(vec![
                ServerConfig::http("shop", url).auth("secret:shop-token"),
            ])
            .unwrap_or_else(|error| panic!("{url}: {error}"));
        }
        // Without a token there is nothing to protect.
        Dispatcher::new(vec![ServerConfig::http(
            "shop",
            "http://shop.example.com/mcp",
        )])
        .expect("plain http without auth");
    }

    /// #16: an HTTP server's `auth` reference becomes its bearer token.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn con_001_an_auth_reference_is_sent_as_the_bearer_token() {
        let server = callgate_testkit::MockServer::builder("shop").build();
        let http = server.serve_http().await.expect("serve");
        let dispatcher = Dispatcher::new(vec![
            ServerConfig::http("shop", http.url()).auth("secret:github-readonly"),
        ])
        .expect("valid")
        .with_secrets(store());

        dispatcher.list_tools("shop").await.expect("listed");

        let requests = server.recorder().requests();
        let authorization = requests
            .iter()
            .find_map(|r| r.headers.get("authorization"))
            .expect("an Authorization header");
        assert_eq!(authorization, &format!("Bearer {TOKEN}"));
    }
}
