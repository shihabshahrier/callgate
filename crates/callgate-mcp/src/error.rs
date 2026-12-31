//! Why a dispatch did not produce a tool result.

use std::fmt;
use std::time::Duration;

use rmcp::service::{ClientInitializeError, ServiceError};

use crate::listing::{ListingLimits, Over};
use crate::stderr::LineRedactor;

/// A call or listing that did not reach a tool result. A tool that answers
/// with `isError: true` is not a `DispatchError`: that is a result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchError {
    code: &'static str,
    server: Option<String>,
    message: String,
    /// For `listing_too_large`, the cap the listing went over.
    limit: Option<&'static str>,
    /// For a `server_unavailable` whose start passed the server's
    /// `timeout` (#477), that limit.
    start_limit: Option<Duration>,
    /// For a `timeout`, how many lines the server wrote while the request
    /// waited that callgate could not read and tied to no request (#453).
    unreadable_lines: u64,
    /// For a `protocol_error`, whether the answer was a line callgate could
    /// not read (#453).
    unreadable_answer: bool,
    /// For a `server_unavailable` whose request the server answered with a
    /// redirect that callgate does not follow (#792), its status.
    redirect: Option<u16>,
    /// The request's own POST was answered 404 for its session (#787).
    session_ended: bool,
    /// The time ran out while the call's tool was checked again (#787).
    in_check: bool,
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
            limit: None,
            start_limit: None,
            unreadable_lines: 0,
            unreadable_answer: false,
            redirect: None,
            session_ended: false,
            in_check: false,
        }
    }

    /// Whether the request's own POST, carrying a session id, was answered
    /// 404: the server had ended the session, and did not take the request
    /// (#787). The one failure after which callgate sends a request again.
    pub(crate) fn session_ended(&self) -> bool {
        self.session_ended
    }

    /// `server` answered with a line callgate could not read (#453): not
    /// JSON, cut short, or a byte that is not UTF-8. The server answered,
    /// so it may have acted; nothing of the line is kept.
    pub(crate) fn unreadable(server: &str) -> Self {
        Self {
            unreadable_answer: true,
            ..Self::new(
                "protocol_error",
                Some(server),
                "it answered with a line callgate could not read (not JSON, cut short, or a \
                 byte that is not UTF-8), so the answer was dropped",
            )
        }
    }

    /// A server that did not answer within `limit` of its start (#477):
    /// it is unavailable, and [`start_timeout`](Self::start_timeout) gives
    /// the limit, so the model can be told it without the message. It
    /// wrote `unreadable_lines` lines callgate could not read in that time
    /// (#453; point 3 of the architect's 8245698866 on #782).
    pub(crate) fn start_timed_out(server: &str, limit: Duration, unreadable_lines: u64) -> Self {
        let mut message = format!(
            "it did not answer within {} s (`timeout`)",
            limit.as_secs_f64()
        );
        if unreadable_lines > 0 {
            message.push_str(&format!(
                "; it wrote {unreadable_lines} line(s) callgate could not read in that time"
            ));
        }
        Self {
            start_limit: Some(limit),
            unreadable_lines,
            ..Self::new("server_unavailable", Some(server), message)
        }
    }

    /// A request to `server` once the dispatcher's shutdown has begun
    /// (#383, criterion 7): no server starts and no lease is given, so
    /// nothing was sent.
    pub fn stopping(server: &str) -> Self {
        Self::new(
            "stopping",
            Some(server),
            "callgate is stopping, so it starts no server and sends nothing",
        )
    }

    /// `server` answered a request with a redirect of `status` that
    /// callgate does not follow (#792): a 301, 302 or 303 wherever it leads,
    /// or a 307 or a 308 to an admitted URL on another origin. Nothing was
    /// sent to its target. Unlike a 307 or a 308 that the lists refuse
    /// ([`not_allowed`]), it is not told as a request not made: a 301, 302
    /// or 303 says nothing of whether the server handled the request, and a
    /// 307 or a 308 that is not followed is reported as unknown. So the error
    /// has no cause, and [`redirect`](Self::redirect) gives the status.
    ///
    /// [`not_allowed`]: Self::not_allowed
    pub(crate) fn redirected(server: &str, status: u16) -> Self {
        Self {
            redirect: Some(status),
            ..Self::new(
                "server_unavailable",
                Some(server),
                format!(
                    "it answered with a redirect (HTTP {status}) that callgate does not \
                     follow, so nothing was sent to its target"
                ),
            )
        }
    }

    /// `server` redirected to `url`, which its `[servers]` lists do not admit
    /// (CON-006).
    pub(crate) fn not_allowed(server: &str, url: &str) -> Self {
        Self::new(
            "not_allowed",
            Some(server),
            format!(
                "it redirected to {url}, which [servers] in the config does not allow, so \
                 nothing was sent there"
            ),
        )
    }

    /// `server`'s tool listing went over `over` (#162).
    pub(crate) fn too_large(
        server: &str,
        over: &Over,
        limits: &ListingLimits,
        redactor: Option<&dyn LineRedactor>,
    ) -> Self {
        let message = over.describe(limits, |name| quoted(name, redactor));
        Self {
            limit: Some(over.key()),
            ..Self::new("listing_too_large", Some(server), message)
        }
    }

    /// A call to `server` whose claim or deadline ran out before the server
    /// could take it: it was not sent.
    pub(crate) fn not_sent_in_time(server: &str) -> Self {
        Self::new(
            "not_sent_in_time",
            Some(server),
            "the call's time to be sent ran out before the server could take it (the server was \
             busy or still starting, its tools were being checked again, or the call was decided \
             too late), so it was not sent",
        )
    }

    /// [`not_sent_in_time`](Self::not_sent_in_time), while its tool was
    /// checked again.
    pub(crate) fn check_too_long(server: &str) -> Self {
        Self {
            in_check: true,
            ..Self::not_sent_in_time(server)
        }
    }

    /// For `not_sent_in_time`, whether the time ran out while the call's
    /// tool was checked again before its send
    /// ([`Dispatcher::call_sending`](crate::Dispatcher::call_sending)).
    pub fn in_check(&self) -> bool {
        self.in_check
    }

    /// A call to `server` that was not sent, or not taken, because the
    /// server's tools are not known to be the ones it was checked with.
    pub(crate) fn listing_changed(server: &str, why: impl fmt::Display) -> Self {
        Self::new(
            "listing_changed",
            Some(server),
            format!("{why}, so the call was not sent"),
        )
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
    /// - `listing_changed`: the server's tools may have changed since they
    ///   were checked (its listing epoch moved), or it ended the HTTP session
    ///   the request was sent on (#787); the request was not taken;
    /// - `not_sent_in_time`: the call's time ran out before the server could
    ///   take it, and it was not sent;
    /// - `protocol_error`: the server answered with a JSON-RPC error or broke
    ///   the protocol;
    /// - `timeout`: the server did not answer in time;
    /// - `unsupported_response`: the server asked for input during the call
    ///   or answered with a task, which callgate does not pass through yet
    ///   (EXP-003);
    /// - `listing_too_large`: the server's tool listing went over a cap
    ///   (#162), which [`limit`](Self::limit) names; its tools are not
    ///   offered;
    /// - `message_too_large`: the server's answer to a call was over the
    ///   16 MiB bound on one message (#170), and was dropped;
    /// - `not_allowed`: the server redirected to a URL that `[servers]` does
    ///   not admit (CON-006), and nothing was sent there.
    pub fn code(&self) -> &'static str {
        self.code
    }

    /// For `listing_too_large`, the cap the listing went over: its
    /// `[limits]` key (`listing_mb`, `listing_tools`, `tool_description_kb`
    /// or `tool_schema_kb`), or `message` for the MCP transport's 16 MiB
    /// bound on one message.
    pub fn limit(&self) -> Option<&'static str> {
        self.limit
    }

    /// For a `server_unavailable` whose start passed the server's
    /// `timeout` (#477), that limit; `None` for every other error.
    pub fn start_timeout(&self) -> Option<Duration> {
        self.start_limit
    }

    /// For a `timeout`, how many lines the server wrote while the request
    /// waited that callgate could not read and tied to no request: one of
    /// them may have been its answer (#453). 0 for every other error.
    pub fn unreadable_lines(&self) -> u64 {
        self.unreadable_lines
    }

    /// Whether this `protocol_error` is an answer that was a line callgate
    /// could not read (#453): the server answered, so it may have acted.
    pub fn unreadable_answer(&self) -> bool {
        self.unreadable_answer
    }

    /// For a `server_unavailable` whose request the server answered with a
    /// redirect that callgate does not follow (#792), its status; `None` for
    /// every other error.
    pub fn redirect(&self) -> Option<u16> {
        self.redirect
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

/// A failed request, by what went wrong. What the server said is redacted
/// with `redactor` before it is cut (#133).
pub(crate) fn service_error(
    server: &str,
    error: ServiceError,
    redactor: Option<&dyn LineRedactor>,
) -> DispatchError {
    match error {
        ServiceError::McpError(data) => DispatchError::new(
            "protocol_error",
            Some(server),
            format!(
                "the server answered with error {}: {}",
                data.code.0,
                bounded(&data.message, redactor)
            ),
        ),
        // The server took nothing: its session had ended (#787). A new one
        // is a new connection, whose tools are checked first.
        ServiceError::TransportSend(error)
            if crate::http::met_ended_session(error.error.as_ref()) =>
        {
            DispatchError {
                session_ended: true,
                ..DispatchError::new(
                    "listing_changed",
                    Some(server),
                    "the server ended its session (HTTP 404), so the request was not made",
                )
            }
        }
        // An HTTP error's whole body can be in it (rmcp's
        // `UnexpectedServerResponse`): the server's text, so redacted and
        // cut like any other (#146). The transport's own error only: the
        // wrapper's text is the transport's Rust type name (#147 review).
        ServiceError::TransportSend(error) => unavailable(
            server,
            format!(
                "could not send the request: {}",
                bounded(&error.error.to_string(), redactor)
            ),
        ),
        ServiceError::TransportClosed => unavailable(server, "the connection closed"),
        ServiceError::Cancelled { .. } => unavailable(server, "the connection was shut down"),
        ServiceError::Timeout { timeout } => timed_out(server, timeout),
        other => DispatchError::new(
            "protocol_error",
            Some(server),
            bounded(&other.to_string(), redactor),
        ),
    }
}

/// A server that did not answer within `limit`.
pub(crate) fn timed_out(server: &str, limit: Duration) -> DispatchError {
    timed_out_after(server, limit, 0)
}

/// A server that did not answer within `limit`, and wrote `unreadable_lines`
/// lines callgate could not read and tied to no request while the request
/// waited (#453).
pub(crate) fn timed_out_after(
    server: &str,
    limit: Duration,
    unreadable_lines: u64,
) -> DispatchError {
    let mut message = format!("no answer within {} ms", limit.as_millis());
    if unreadable_lines > 0 {
        message.push_str(&format!(
            "; it wrote {unreadable_lines} line(s) callgate could not read in that time"
        ));
    }
    DispatchError {
        unreadable_lines,
        ..DispatchError::new("timeout", Some(server), message)
    }
}

/// A connection that could not be set up. What the server said is redacted
/// with `redactor` before it is cut (#133).
pub(crate) fn init_error(
    server: &str,
    error: ClientInitializeError,
    redactor: Option<&dyn LineRedactor>,
) -> DispatchError {
    match error {
        ClientInitializeError::TransportError { .. }
        | ClientInitializeError::ConnectionClosed(_)
        | ClientInitializeError::Cancelled => unavailable(
            server,
            format!(
                "could not connect: {}",
                bounded(&error.to_string(), redactor)
            ),
        ),
        other => DispatchError::new(
            "protocol_error",
            Some(server),
            format!(
                "could not set up the MCP session: {}",
                bounded(&other.to_string(), redactor)
            ),
        ),
    }
}

/// Longest server-supplied value a message quotes, in characters (#139).
const MAX_QUOTED_CHARS: usize = 64;

/// Server-supplied `text` for a message that quotes it: redacted with
/// `redactor` first (a server can echo its credential there too, #146), then
/// each control or invisible character escaped as `\u{…}`, then cut at 64
/// characters with `…`, the start of a secret at the cut dropped, so a value
/// can neither drive a terminal, flood a message nor show part of a secret.
pub(crate) fn quoted(text: &str, redactor: Option<&dyn LineRedactor>) -> String {
    let text = match redactor {
        Some(redactor) => redactor.redact(text),
        None => text.to_owned(),
    };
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
            let partial = redactor.map_or(0, |redactor| redactor.partial_suffix(&out));
            let mut end = out.len().saturating_sub(partial);
            while !out.is_char_boundary(end) {
                end -= 1;
            }
            out.truncate(end);
            out.push('…');
            return out;
        }
        chars += width;
        out.push_str(&piece);
    }
    out
}

/// The start of a server's text, `text`, as [`quoted`] names it, `cut` when
/// the text went on past it. Cut before it was redacted, it may end in the
/// start of a secret the redactor cannot match: that start is dropped as
/// `quoted` drops one at its own cut (F1 of the re-review of #339), and the
/// cut is marked. For a refused key, and the first line of a server that
/// callgate could not read (#453).
pub(crate) fn quoted_start(text: &str, cut: bool, redactor: Option<&dyn LineRedactor>) -> String {
    match redactor {
        Some(redactor) if cut => {
            let mut redacted = redactor.redact(text);
            let mut end = redacted
                .len()
                .saturating_sub(redactor.partial_suffix(&redacted));
            while !redacted.is_char_boundary(end) {
                end -= 1;
            }
            redacted.truncate(end);
            redacted.push('…');
            quoted(&redacted, Some(redactor))
        }
        _ => quoted(text, redactor),
    }
}

/// `text`, which a server sent, redacted with `redactor`, then cut to at
/// most [`MAX_SERVER_MESSAGE_CHARS`] characters, `…` included (#133, #146).
/// Redacting first means a secret the
/// cut would split is whole when it is matched. The start of a secret just
/// before the cut is dropped too, so no part of one is kept whatever the
/// order.
pub(crate) fn bounded(text: &str, redactor: Option<&dyn LineRedactor>) -> String {
    callgate_proto::text::redact_and_cut_chars(text, MAX_SERVER_MESSAGE_CHARS, "…", redactor)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Replaces one secret, and reports a cut-short start of it.
    struct One(&'static str);

    impl LineRedactor for One {
        fn redact(&self, line: &str) -> String {
            line.replace(self.0, "[REDACTED:tok]")
        }

        fn partial_suffix(&self, text: &str) -> usize {
            (1..self.0.len())
                .rev()
                .find(|n| text.ends_with(&self.0[..*n]))
                .unwrap_or(0)
        }
    }

    const SECRET: &str = "tok-CANARY-straddle-0123456789abcdef";

    #[test]
    fn dx_005_a_message_is_redacted_before_it_is_cut() {
        // The cut falls inside the secret: 480 + 1 + 19 = 500 characters.
        let message = format!("{} {SECRET}", "0".repeat(480));
        let shown = bounded(&message, Some(&One(SECRET)));
        assert!(!shown.contains("tok-CANARY"), "{shown}");
        assert!(shown.ends_with(" [REDACTED:tok]"), "{shown}");
        // Without a redactor, the cut alone is applied.
        assert!(bounded(&message, None).contains("tok-CANARY-stradd"));
    }

    #[test]
    fn dx_005_the_start_of_a_secret_at_the_cut_is_dropped() {
        // A server that sent only the secret's first characters, at the cut.
        let message = format!("{} {}{}", "0".repeat(480), &SECRET[..19], "x".repeat(50));
        let shown = bounded(&message, Some(&One(SECRET)));
        assert!(!shown.contains("tok-CANARY"), "{shown}");
        assert_eq!(shown, format!("{} …", "0".repeat(480)));
    }

    /// #147 review: a failed send shows the transport's error, not the
    /// transport's Rust type name.
    #[test]
    fn con_001_a_failed_send_shows_the_error_not_the_transport_type() {
        // Its name is the transport's type, as for the HTTP transport.
        type Pipe = rmcp::transport::async_rw::AsyncRwTransport<
            rmcp::RoleClient,
            tokio::io::Empty,
            tokio::io::Sink,
        >;
        let error = ServiceError::TransportSend(rmcp::transport::DynamicTransportError::new::<
            Pipe,
            rmcp::RoleClient,
        >(std::io::Error::other(
            "Unexpected server response: 502 bad gateway",
        )));
        assert!(error.to_string().contains("AsyncRwTransport"), "{error}");
        let shown = service_error("api", error, None);
        assert_eq!(shown.code(), "server_unavailable");
        assert_eq!(
            shown.message(),
            "could not send the request: Unexpected server response: 502 bad gateway"
        );
    }

    #[test]
    fn con_001_a_quoted_value_is_escaped_and_cut_at_64_characters() {
        assert_eq!(quoted("2025-11-25", None), "2025-11-25");
        assert_eq!(
            quoted("2025-11-25\u{1b}]0;owned\u{7}\u{202e}", None),
            "2025-11-25\\u{1b}]0;owned\\u{7}\\u{202e}"
        );
        let long = quoted(&"x".repeat(10_000), None);
        assert_eq!(long.chars().count(), MAX_QUOTED_CHARS + 1, "{long}");
        assert!(long.ends_with('…'));
    }

    /// #139, #146: a server's version string is redacted before it is cut,
    /// wherever a secret falls.
    #[test]
    fn con_001_a_quoted_value_is_redacted_before_it_is_cut() {
        for n in 30..70 {
            let version = format!("{} {SECRET}", "2".repeat(n));
            let shown = quoted(&version, Some(&One(SECRET)));
            assert!(!shown.contains("tok-CANA"), "{n}: {shown}");
        }
        // The start of one, at the cut, goes too.
        let version = format!("{}{}", "2".repeat(50), &SECRET[..20]);
        assert_eq!(
            quoted(&version, Some(&One(SECRET))),
            format!("{}…", "2".repeat(50))
        );
    }

    /// #453: an answer callgate could not read is a `protocol_error` that
    /// says so in callgate's own words. A timeout counts the lines callgate
    /// could not read only when there were some, and is otherwise as it was.
    #[test]
    fn tru_002_an_unreadable_answer_and_a_timeout_after_unreadable_lines() {
        let error = DispatchError::unreadable("svc");
        assert_eq!(error.code(), "protocol_error");
        assert!(error.unreadable_answer());
        assert_eq!(error.unreadable_lines(), 0);
        assert!(
            error.message().contains("a line callgate could not read"),
            "{error}"
        );
        let limit = Duration::from_secs(2);
        let plain = timed_out("svc", limit);
        assert_eq!(
            (plain.code(), plain.message(), plain.unreadable_lines()),
            ("timeout", "no answer within 2000 ms", 0)
        );
        assert!(!plain.unreadable_answer());
        assert_eq!(timed_out_after("svc", limit, 0), plain);
        let counted = timed_out_after("svc", limit, 3);
        assert_eq!(counted.unreadable_lines(), 3);
        assert_eq!(
            counted.message(),
            "no answer within 2000 ms; it wrote 3 line(s) callgate could not read in that time"
        );
    }

    /// #453, point 3 of the architect's 8245698866 on #782: a start that
    /// ends at its `timeout` says how many lines callgate could not read
    /// arrived in that time, as a call's `timeout` does, when there were
    /// some; otherwise it is as it was.
    #[test]
    fn tru_002_a_start_that_ends_at_its_timeout_says_how_many_lines_came() {
        let limit = Duration::from_secs(3);
        let plain = DispatchError::start_timed_out("svc", limit, 0);
        assert_eq!(plain.message(), "it did not answer within 3 s (`timeout`)");
        assert_eq!(plain.unreadable_lines(), 0);
        let counted = DispatchError::start_timed_out("svc", limit, 2);
        assert_eq!(
            (
                counted.code(),
                counted.start_timeout(),
                counted.unreadable_lines()
            ),
            ("server_unavailable", Some(limit), 2)
        );
        assert_eq!(
            counted.message(),
            "it did not answer within 3 s (`timeout`); it wrote 2 line(s) callgate could not \
             read in that time"
        );
    }
}
