//! Why a dispatch did not produce a tool result.

use std::fmt;
use std::time::Duration;

use rmcp::service::{ClientInitializeError, ServiceError};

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

    /// What went wrong, for an operator: it can name host paths, commands
    /// and secret names, so it is not for a model as it is.
    pub fn message(&self) -> &str {
        &self.message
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

/// Longest server-supplied text kept in a [`DispatchError`]; the rest is
/// cut, so a server cannot flood the model with an error message.
const MAX_SERVER_MESSAGE_CHARS: usize = 500;

pub(crate) fn unavailable(server: &str, message: impl Into<String>) -> DispatchError {
    DispatchError::new("server_unavailable", Some(server), message)
}

/// A failed request, by what went wrong.
pub(crate) fn service_error(server: &str, error: ServiceError) -> DispatchError {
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
        ServiceError::Timeout { timeout } => timed_out(server, timeout),
        other => DispatchError::new("protocol_error", Some(server), bounded(&other.to_string())),
    }
}

/// A server that did not answer within `limit`.
pub(crate) fn timed_out(server: &str, limit: Duration) -> DispatchError {
    DispatchError::new(
        "timeout",
        Some(server),
        format!("no answer within {} ms", limit.as_millis()),
    )
}

/// A connection that could not be set up.
pub(crate) fn init_error(server: &str, error: ClientInitializeError) -> DispatchError {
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

/// Longest server-supplied value a message quotes, in characters (#139).
const MAX_QUOTED_CHARS: usize = 64;

/// Server-supplied `text` for a message that quotes it: each control or
/// invisible character escaped as `\u{…}`, then cut at 64 characters with
/// `…`, so a value can neither drive a terminal nor flood a message.
pub(crate) fn quoted(text: &str) -> String {
    let mut out = String::new();
    let mut chars = 0;
    for c in text.chars() {
        let piece = if c.is_control() || callgate_proto::text::is_invisible(c) {
            format!("\\u{{{:x}}}", u32::from(c))
        } else {
            c.to_string()
        };
        let width = piece.chars().count();
        // An escape is never split.
        if chars + width > MAX_QUOTED_CHARS {
            out.push('…');
            return out;
        }
        chars += width;
        out.push_str(&piece);
    }
    out
}

/// `text`, cut at [`MAX_SERVER_MESSAGE_CHARS`].
pub(crate) fn bounded(text: &str) -> String {
    match text.char_indices().nth(MAX_SERVER_MESSAGE_CHARS) {
        Some((cut, _)) => format!("{}…", &text[..cut]),
        None => text.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn con_001_a_quoted_value_is_escaped_and_cut_at_64_characters() {
        assert_eq!(quoted("2025-11-25"), "2025-11-25");
        assert_eq!(
            quoted("2025-11-25\u{1b}]0;owned\u{7}\u{202e}"),
            "2025-11-25\\u{1b}]0;owned\\u{7}\\u{202e}"
        );
        let long = quoted(&"x".repeat(10_000));
        assert_eq!(long.chars().count(), MAX_QUOTED_CHARS + 1, "{long}");
        assert!(long.ends_with('…'));
    }
}
