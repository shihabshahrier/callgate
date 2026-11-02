//! Why a dispatch did not produce a tool result.

use std::fmt;

/// A call or listing that did not reach a tool result. A tool that answers
/// with `isError: true` is not a `DispatchError`: that is a result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchError {
    code: &'static str,
    server: Option<String>,
    message: String,
}

impl DispatchError {
    pub(crate) fn new(
        code: &'static str,
        server: Option<&str>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            server: server.map(str::to_owned),
            message: message.into(),
        }
    }

    /// A machine-readable reason:
    ///
    /// - `invalid_config`: [`Dispatcher::new`](crate::Dispatcher::new)
    ///   refused the server list;
    /// - `unknown_server`: no server has that name, or the tool name has no
    ///   `<server>.` part;
    /// - `invalid_arguments`: the call's arguments are not a JSON object;
    /// - `tool_mismatch`: the call is for another tool than its permit;
    /// - `args_mismatch`: the call's arguments are not the ones its permit
    ///   was issued for;
    /// - `server_unavailable`: the server could not be started or reached,
    ///   or the connection closed;
    /// - `secret_missing` (or another secret-store code, such as
    ///   `value_too_short`): a `secret:` reference in the server's settings
    ///   could not be resolved; the message names the secret and the backend,
    ///   never a value;
    /// - `protocol_error`: the server answered with a JSON-RPC error or broke
    ///   the protocol;
    /// - `timeout`: the server did not answer in time;
    /// - `unsupported_response`: the server asked for input during the call
    ///   or answered with a task, which callgate does not pass through yet
    ///   (EXP-003).
    pub fn code(&self) -> &'static str {
        self.code
    }

    /// The server the error is about, when there is one.
    pub fn server(&self) -> Option<&str> {
        self.server.as_deref()
    }
}

impl fmt::Display for DispatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.server {
            Some(server) => write!(f, "{}: server `{server}`: {}", self.code, self.message),
            None => write!(f, "{}: {}", self.code, self.message),
        }
    }
}

impl std::error::Error for DispatchError {}
