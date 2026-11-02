//! One downstream server, as a `[server.<name>]` entry describes it.

use std::path::PathBuf;

/// How to reach one downstream server: a child process speaking MCP on its
/// stdin and stdout, or a Streamable HTTP endpoint.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub(crate) name: String,
    pub(crate) transport: Transport,
    /// `args` or `env` given for an HTTP server, or `auth` or `headers` for
    /// a stdio one, where they mean nothing;
    /// [`Dispatcher::new`](crate::Dispatcher::new) refuses the config.
    pub(crate) misplaced_setting: Option<&'static str>,
}

#[derive(Debug, Clone)]
pub(crate) enum Transport {
    Stdio {
        command: PathBuf,
        args: Vec<String>,
        env: Vec<(String, String)>,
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
                args: Vec::new(),
                env: Vec::new(),
            },
            misplaced_setting: None,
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
            misplaced_setting: None,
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

    /// The server's name, the `<server>` in `<server>.<tool>`.
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// Letters, digits, `_` and `-`, as `callgate check` requires.
pub(crate) fn is_server_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}
