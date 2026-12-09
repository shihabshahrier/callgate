//! One downstream server, as a `[server.<name>]` entry describes it.

use std::path::PathBuf;
use std::time::Duration;

use crate::connection::SECRET_PREFIX;

/// Default for [`ServerConfig::timeout`].
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
/// Default for [`ServerConfig::concurrency`].
pub const DEFAULT_CONCURRENCY: usize = 8;

/// How to reach one downstream server: a child process speaking MCP on its
/// stdin and stdout, or a Streamable HTTP endpoint.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub(crate) name: String,
    pub(crate) transport: Transport,
    pub(crate) timeout: Duration,
    pub(crate) concurrency: usize,
    /// `args` or `env` given for an HTTP server, or `auth` or `headers` for
    /// a stdio one, where they mean nothing;
    /// [`Dispatcher::new`](crate::Dispatcher::new) refuses the config.
    pub(crate) misplaced_setting: Option<&'static str>,
    /// The `[servers]` lists that admitted it (CON-006): a redirect is
    /// followed only to a URL they admit too.
    pub(crate) lists: Option<std::sync::Arc<crate::server_lists::ServerLists>>,
}

/// What a [`ServerConfig`] holds, for showing it ([`ServerConfig::configured`]).
#[derive(Debug, Clone, Copy)]
pub struct Configured<'a> {
    /// `args`, as given.
    pub args: &'a [String],
    /// `env`: each name and its value or `secret:<name>` reference.
    pub env: &'a [(String, String)],
    /// `env_inherit`.
    pub env_inherit: &'a [String],
    /// `headers`: each name and its `secret:<name>` reference.
    pub headers: &'a [(String, String)],
    /// `timeout`.
    pub timeout: Duration,
    /// `concurrency`.
    pub concurrency: usize,
}

#[derive(Debug, Clone)]
pub(crate) enum Transport {
    Stdio {
        command: PathBuf,
        /// The process's `argv[0]`, when it is not `command`: a server
        /// started as the program `[servers]` matched keeps the path its
        /// command resolved to, as a venv's interpreter or a busybox-style
        /// program needs (CON-006, #245 review R2).
        arg0: Option<PathBuf>,
        args: Vec<String>,
        env: Vec<(String, String)>,
        /// Names of more of callgate's variables to pass on (`env_inherit`).
        inherit: Vec<String>,
    },
    Http {
        url: String,
        /// `secret:<name>` of the bearer token sent on every request.
        auth: Option<String>,
        /// Header names and the `secret:<name>` of each value, sent on every
        /// request (#17).
        headers: Vec<(String, String)>,
    },
}

impl ServerConfig {
    /// A server started as `command` (no shell), speaking MCP over stdio.
    pub fn stdio(name: impl Into<String>, command: impl Into<PathBuf>) -> Self {
        Self {
            name: name.into(),
            transport: Transport::Stdio {
                command: command.into(),
                arg0: None,
                args: Vec::new(),
                env: Vec::new(),
                inherit: Vec::new(),
            },
            timeout: DEFAULT_TIMEOUT,
            concurrency: DEFAULT_CONCURRENCY,
            misplaced_setting: None,
            lists: None,
        }
    }

    /// A server at a Streamable HTTP endpoint (`http://` or `https://`).
    pub fn http(name: impl Into<String>, url: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            transport: Transport::Http {
                url: url.into(),
                auth: None,
                headers: Vec::new(),
            },
            timeout: DEFAULT_TIMEOUT,
            concurrency: DEFAULT_CONCURRENCY,
            misplaced_setting: None,
            lists: None,
        }
    }

    /// Arguments for a stdio server's command, passed as they are.
    pub fn args(mut self, args: impl IntoIterator<Item = impl Into<String>>) -> Self {
        match &mut self.transport {
            Transport::Stdio { args: list, .. } => list.extend(args.into_iter().map(Into::into)),
            Transport::Http { .. } => self.misplaced_setting = Some("args"),
        }
        self
    }

    /// An environment variable for a stdio server's process, on top of the
    /// few it inherits (see [`INHERITED_ENV`](crate::INHERITED_ENV)). A value
    /// `secret:<name>` is resolved from the secret store when the process
    /// starts, in callgate's process only, and never stored here.
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        match &mut self.transport {
            Transport::Stdio { env, .. } => env.push((key.into(), value.into())),
            Transport::Http { .. } => self.misplaced_setting = Some("env"),
        }
        self
    }

    /// Names of more of callgate's environment variables a stdio server's
    /// process gets, when they are set (`[server.<name>] env_inherit`, for
    /// example `HTTPS_PROXY`): names only, never values. Each must be an
    /// environment variable name (`[A-Z_][A-Z0-9_]*`) and not `CALLGATE_*`;
    /// [`Dispatcher::new`](crate::Dispatcher::new) refuses anything else.
    pub fn env_inherit(mut self, names: impl IntoIterator<Item = impl Into<String>>) -> Self {
        match &mut self.transport {
            Transport::Stdio { inherit, .. } => inherit.extend(names.into_iter().map(Into::into)),
            Transport::Http { .. } => self.misplaced_setting = Some("env_inherit"),
        }
        self
    }

    /// The bearer token an HTTP server gets on every request, as
    /// `secret:<name>`: resolved from the secret store when the connection
    /// opens (`[server.<name>] auth`).
    pub fn auth(mut self, reference: impl Into<String>) -> Self {
        match &mut self.transport {
            Transport::Http { auth, .. } => *auth = Some(reference.into()),
            Transport::Stdio { .. } => self.misplaced_setting = Some("auth"),
        }
        self
    }

    /// A header an HTTP server gets on every request, its value as
    /// `secret:<name>`: resolved from the secret store when the connection
    /// opens (`[server.<name>] headers`, #17). The name is an HTTP token,
    /// compared without case; see [`Dispatcher::new`](crate::Dispatcher::new)
    /// for the names it refuses.
    pub fn header(mut self, name: impl Into<String>, reference: impl Into<String>) -> Self {
        match &mut self.transport {
            Transport::Http { headers, .. } => headers.push((name.into(), reference.into())),
            Transport::Stdio { .. } => self.misplaced_setting = Some("headers"),
        }
        self
    }

    /// How long one request to the server may take (default 60 s): starting
    /// the server, a tool call, one page of `tools/list`, or a health check.
    /// It counts from when the request is sent, not while it waits for a
    /// [`concurrency`](Self::concurrency) slot.
    pub fn timeout(mut self, limit: Duration) -> Self {
        self.timeout = limit;
        self
    }

    /// The most requests in flight to the server at once (default 8). More
    /// wait for a slot, in order; they do not fail.
    pub fn concurrency(mut self, limit: usize) -> Self {
        self.concurrency = limit;
        self
    }

    /// The server's name, the `<server>` in `<server>.<tool>`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// A stdio server's command, as configured; `None` for an HTTP server.
    pub fn command(&self) -> Option<&std::path::Path> {
        match &self.transport {
            Transport::Stdio { command, .. } => Some(command),
            Transport::Http { .. } => None,
        }
    }

    /// What the server was configured with, defaults applied: what
    /// `callgate::config::effective` shows (#197). The transport's other
    /// settings are empty: a stdio server has no headers, an HTTP server no
    /// arguments.
    pub fn configured(&self) -> Configured<'_> {
        let (args, env, env_inherit, headers): (&[_], &[_], &[_], &[_]) = match &self.transport {
            Transport::Stdio {
                args, env, inherit, ..
            } => (args, env, inherit, &[]),
            Transport::Http { headers, .. } => (&[], &[], &[], headers),
        };
        Configured {
            args,
            env,
            env_inherit,
            headers,
            timeout: self.timeout,
            concurrency: self.concurrency,
        }
    }

    /// The name of every secret the server's settings refer to, in the
    /// order they are set, as the connection resolves them: an `env` or
    /// `auth` value `secret:<name>`, and every header value (with or
    /// without the prefix). A caller can resolve them all before the server
    /// starts (CRD-003).
    pub fn secret_references(&self) -> Vec<&str> {
        fn reference(value: &str) -> Option<&str> {
            value.strip_prefix(SECRET_PREFIX)
        }
        match &self.transport {
            Transport::Stdio { env, .. } => env
                .iter()
                .filter_map(|(_, value)| reference(value))
                .collect(),
            Transport::Http { auth, headers, .. } => auth
                .as_deref()
                .and_then(reference)
                .into_iter()
                .chain(
                    headers
                        .iter()
                        .map(|(_, value)| reference(value).unwrap_or(value)),
                )
                .collect(),
        }
    }
}

/// Letters, digits, `_` and `-`, as `callgate check` requires.
pub(crate) fn is_server_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crd_003_a_server_names_every_secret_it_refers_to() {
        let stdio = ServerConfig::stdio("a", "a")
            .env("PLAIN", "value")
            .env("TOKEN", "secret:a-token")
            .env("OTHER", "secret:a-other");
        assert_eq!(stdio.secret_references(), ["a-token", "a-other"]);
        let http = ServerConfig::http("b", "https://b.example")
            .auth("secret:b-token")
            .header("X-Key", "secret:b-key")
            .header("X-Bare", "b-bare");
        assert_eq!(http.secret_references(), ["b-token", "b-key", "b-bare"]);
        assert!(ServerConfig::stdio("c", "c").secret_references().is_empty());
    }
}
