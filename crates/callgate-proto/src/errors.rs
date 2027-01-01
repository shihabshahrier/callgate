//! Errors written for models (DX-002): what failed, why, and what to try
//! next.
//!
//! Every error that reaches a model is a [`ModelError`]: a stable
//! [`ErrorCode`], and three sentences, `message` (what failed), `reason`
//! (why) and `next` (what to try instead), with optional JSON `details`. The
//! front end renders it as a tool result with `isError: true`, its
//! [`text`](ModelError::text) as the only text block and its
//! [`structured`](ModelError::structured) form as `structuredContent`.
//!
//! Rendering is deterministic and bounded: the text is at most
//! [`MAX_TEXT_BYTES`], each sentence at most [`MAX_TEXT_BYTES`], and the
//! details at most [`MAX_DETAILS_BYTES`] serialized; longer ones are cut and
//! end with [`TRUNCATED`].

use std::fmt;

use serde_json::{Map, Value};

/// Longest rendered text of one error, and longest of each of its sentences,
/// in bytes.
pub const MAX_TEXT_BYTES: usize = 1024;

/// Longest `details` of one error, serialized, in bytes.
pub const MAX_DETAILS_BYTES: usize = 4096;

/// What ends a cut text.
pub const TRUNCATED: &str = "…";

/// Why a call failed, as the model sees it: stable snake_case codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorCode {
    /// The policy does not allow the call: a deny rule, or no rule allowing
    /// it (default deny).
    Denied,
    /// The policy asks for a person's approval, and approvals are not
    /// available yet, so the call is refused.
    ApprovalUnavailable,
    /// The policy asked for a person's approval, and the request expired
    /// before anyone answered it, so the call is refused (APP-003).
    ApprovalExpired,
    /// The policy asked for a person's approval, and the person refused
    /// the call (APP-005).
    ApprovalDenied,
    /// The policy asked for a person's approval, and nobody has answered
    /// yet: the run is stored and waits without its worker, and is resumed
    /// once the request is answered (APP-006; the shape is #214's ruling).
    ApprovalPending,
    /// A budget or rate limit refused the call (GAT-007): the message names
    /// the first refusing budget and, for a rate, when its window resets.
    BudgetExceeded,
    /// The conversation's taint could not be read from the store, so the
    /// call was refused before it was sent; or what a run read could not be
    /// added to it, so its answer was withheld (GAT-005; fail closed).
    TaintUnavailable,
    /// The call's arguments name a path callgate keeps for itself (its
    /// config, policy, lock, journal, keys or state), so the gate refused it
    /// before its policy, and nothing can allow it (#297; invariant I4).
    ProtectedPath,
    /// Checking the call's arguments for protected paths costs more than one
    /// call may, so the gate refused it before its policy, and nothing can
    /// allow it (#846). The same text in smaller parts may pass.
    ArgumentsTooCostly,
    /// A run reached its `[limits] denials_per_run`th denied call, which
    /// ended it (APP-008): the message names the refused tools, never
    /// their arguments.
    TooManyDenials,
    /// The gate could not record its decision, so it refused the call: no
    /// audit, no action.
    DecisionLogUnavailable,
    /// The journal could not store a record of the run, so no further call
    /// of the run is made.
    JournalError,
    /// An answer to an approval request was refused: its `requestState`
    /// does not verify, or it is not in the answer's form. The request
    /// stays pending (APP-005; an answer code, the same in every channel).
    InvalidAnswer,
    /// An answer came for an approval request that is decided already, or
    /// expired (APP-005; an answer code).
    ApprovalDecided,
    /// An answer named an approval request there is none of (APP-005; an
    /// answer code).
    UnknownApproval,
    /// An answer came for a pending approval request whose row the store
    /// cannot read (#588; an answer code): it takes no answer, and ends when
    /// it expires.
    ApprovalUnreadable,
    /// `resume_run` named no run of the caller suspended for approval
    /// (APP-006): a made-up, malformed or finished run, alike.
    UnknownRun,
    /// `resume_run` named a run another callgate process is resuming now
    /// (APP-006): retryable once the claim's lease passes, which
    /// `details.retry_after_ms` gives (A2 of the review of #280).
    RunResuming,
    /// A resumed run's call was sent before callgate stopped, and its
    /// result was never recorded: it is never sent again, and the run stops
    /// (JRN-004).
    UnknownOutcome,
    /// A call's arguments do not match its tool's input schema (or a
    /// meta-tool's).
    InvalidArguments,
    /// The tool's input schema does not compile, so no call to it is made.
    ToolSchemaInvalid,
    /// No connected server offers a tool by that name.
    UnknownTool,
    /// The tool is direct only, and a script called it (EXP-004); the script
    /// sees `PermissionError`.
    NotCallableFromCode,
    /// The tool is code only, and it was called directly (EXP-004).
    NotCallableDirectly,
    /// The tool changed, or is new, since an operator pinned the server's
    /// tools, and waits for an operator to accept it (CON-004).
    ToolQuarantined,
    /// The tool ran and reported an error (`isError: true`).
    ToolError,
    /// callgate cannot run scripts here: no executor, or no sandbox for it.
    ExecutorUnavailable,
    /// The script was refused before it ran: a call to a tool does not match
    /// the tool's stub (an unknown tool, an unknown, missing or mistyped
    /// argument, a positional one), as the type check found (EXE-005).
    TypeError,
    /// The script did not run to its end: it does not parse, uses a feature
    /// the interpreter does not have, or raised an exception.
    ScriptError,
    /// The script hit one of its run's limits (time, memory, calls, output,
    /// recursion, message size) and was stopped.
    LimitExceeded,
    /// A script asked `callgate.read_output` for an output this session no
    /// longer holds: evicted, expired, from another session, or never made.
    UnknownHandle,
    /// The tool's server could not be started or reached, or its connection
    /// closed during the call.
    ServerUnavailable,
    /// The tool's server did not answer in time.
    Timeout,
    /// The tool's server answered with a protocol error, or broke the
    /// protocol.
    ProtocolError,
    /// The tool's server answered in a way callgate does not pass on yet,
    /// such as asking for input during the call.
    UnsupportedResponse,
    /// The credentials callgate holds for the tool's server could not be
    /// used.
    CredentialsUnavailable,
    /// callgate failed in a way that is not the call's fault.
    InternalError,
}

impl ErrorCode {
    /// Every code, in catalog order.
    pub const ALL: &[ErrorCode] = &[
        ErrorCode::Denied,
        ErrorCode::ApprovalUnavailable,
        ErrorCode::ApprovalExpired,
        ErrorCode::ApprovalDenied,
        ErrorCode::ApprovalPending,
        ErrorCode::BudgetExceeded,
        ErrorCode::TaintUnavailable,
        ErrorCode::ProtectedPath,
        ErrorCode::ArgumentsTooCostly,
        ErrorCode::TooManyDenials,
        ErrorCode::DecisionLogUnavailable,
        ErrorCode::JournalError,
        ErrorCode::UnknownOutcome,
        ErrorCode::InvalidAnswer,
        ErrorCode::ApprovalDecided,
        ErrorCode::UnknownApproval,
        ErrorCode::ApprovalUnreadable,
        ErrorCode::UnknownRun,
        ErrorCode::RunResuming,
        ErrorCode::InvalidArguments,
        ErrorCode::ToolSchemaInvalid,
        ErrorCode::UnknownTool,
        ErrorCode::NotCallableFromCode,
        ErrorCode::NotCallableDirectly,
        ErrorCode::ToolQuarantined,
        ErrorCode::ToolError,
        ErrorCode::ExecutorUnavailable,
        ErrorCode::TypeError,
        ErrorCode::ScriptError,
        ErrorCode::LimitExceeded,
        ErrorCode::UnknownHandle,
        ErrorCode::ServerUnavailable,
        ErrorCode::Timeout,
        ErrorCode::ProtocolError,
        ErrorCode::UnsupportedResponse,
        ErrorCode::CredentialsUnavailable,
        ErrorCode::InternalError,
    ];

    /// The code as the model sees it, such as `denied`.
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::Denied => "denied",
            ErrorCode::ApprovalUnavailable => "approval_unavailable",
            ErrorCode::ApprovalExpired => "approval_expired",
            ErrorCode::ApprovalDenied => "approval_denied",
            ErrorCode::ApprovalPending => "approval_pending",
            ErrorCode::BudgetExceeded => "budget_exceeded",
            ErrorCode::TaintUnavailable => "taint_unavailable",
            ErrorCode::ProtectedPath => "protected_path",
            ErrorCode::ArgumentsTooCostly => "arguments_too_costly",
            ErrorCode::TooManyDenials => "too_many_denials",
            ErrorCode::InvalidAnswer => "invalid_answer",
            ErrorCode::ApprovalDecided => "approval_decided",
            ErrorCode::UnknownApproval => "unknown_approval",
            ErrorCode::ApprovalUnreadable => "approval_unreadable",
            ErrorCode::UnknownRun => "unknown_run",
            ErrorCode::RunResuming => "run_resuming",
            ErrorCode::DecisionLogUnavailable => "decision_log_unavailable",
            ErrorCode::JournalError => "journal_error",
            ErrorCode::UnknownOutcome => "unknown_outcome",
            ErrorCode::InvalidArguments => "invalid_arguments",
            ErrorCode::ToolSchemaInvalid => "tool_schema_invalid",
            ErrorCode::UnknownTool => "unknown_tool",
            ErrorCode::NotCallableFromCode => "not_callable_from_code",
            ErrorCode::NotCallableDirectly => "not_callable_directly",
            ErrorCode::ToolQuarantined => "tool_quarantined",
            ErrorCode::ToolError => "tool_error",
            ErrorCode::ExecutorUnavailable => "executor_unavailable",
            ErrorCode::TypeError => "type_error",
            ErrorCode::ScriptError => "script_error",
            ErrorCode::LimitExceeded => "limit_exceeded",
            ErrorCode::UnknownHandle => "unknown_handle",
            ErrorCode::ServerUnavailable => "server_unavailable",
            ErrorCode::Timeout => "timeout",
            ErrorCode::ProtocolError => "protocol_error",
            ErrorCode::UnsupportedResponse => "unsupported_response",
            ErrorCode::CredentialsUnavailable => "credentials_unavailable",
            ErrorCode::InternalError => "internal_error",
        }
    }
}

impl std::str::FromStr for ErrorCode {
    type Err = String;

    /// The code `text` names, as [`as_str`](Self::as_str) writes it.
    fn from_str(text: &str) -> Result<Self, String> {
        Self::ALL
            .iter()
            .copied()
            .find(|code| code.as_str() == text)
            .ok_or_else(|| format!("unknown error code `{text}`"))
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An error for a model: the only kind of error that reaches one.
#[derive(Debug, Clone, PartialEq)]
pub struct ModelError {
    code: ErrorCode,
    message: String,
    reason: String,
    next: String,
    details: Option<Value>,
}

impl ModelError {
    /// An error with `code`, and three sentences: what failed, why, and what
    /// to try next. Each is cut at [`MAX_TEXT_BYTES`].
    pub fn new(
        code: ErrorCode,
        message: impl Into<String>,
        reason: impl Into<String>,
        next: impl Into<String>,
    ) -> Self {
        Self {
            code,
            message: cut(message.into(), MAX_TEXT_BYTES),
            reason: cut(reason.into(), MAX_TEXT_BYTES),
            next: cut(next.into(), MAX_TEXT_BYTES),
            details: None,
        }
    }

    /// As [`new`](Self::new), for an error whose `reason` comes from outside
    /// callgate (a tool's or a server's own message). The reason is
    /// redacted with `redact` first, then cut so that neither it nor the
    /// text rendering needs another cut, dropping the start of a secret at
    /// the cut (CRD-003, #146). A cut before the redaction could leave part
    /// of a secret that the redactor, which matches whole values, misses.
    pub fn with_outside_reason(
        code: ErrorCode,
        message: impl Into<String>,
        reason: &str,
        next: impl Into<String>,
        redact: Option<&dyn crate::text::Redact>,
    ) -> Self {
        let message = cut(message.into(), MAX_TEXT_BYTES);
        let next = cut(next.into(), MAX_TEXT_BYTES);
        // The text rendering besides the reason: `<code>:`, then a space
        // before each sentence.
        let sentence = |text: &str| if text.is_empty() { 0 } else { 1 + text.len() };
        let around = code.as_str().len() + 1 + sentence(&message) + 1 + sentence(&next);
        let room = MAX_TEXT_BYTES.saturating_sub(around);
        let reason = crate::text::redact_and_cut_bytes(reason, room, TRUNCATED, redact);
        Self {
            code,
            message,
            reason,
            next,
            details: None,
        }
    }

    /// Adds `details`. Details longer than [`MAX_DETAILS_BYTES`] serialized
    /// become their serialized text, cut and marked [`TRUNCATED`].
    pub fn details(mut self, details: Value) -> Self {
        let text = details.to_string();
        self.details = Some(if text.len() <= MAX_DETAILS_BYTES {
            details
        } else {
            Value::String(cut(text, MAX_DETAILS_BYTES))
        });
        self
    }

    /// The error's code.
    pub fn code(&self) -> ErrorCode {
        self.code
    }

    /// What failed.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Why it failed.
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// What to try instead.
    pub fn next(&self) -> &str {
        &self.next
    }

    /// The details, when there are any.
    pub fn details_value(&self) -> Option<&Value> {
        self.details.as_ref()
    }

    /// The text rendering, at most [`MAX_TEXT_BYTES`]: `<code>: ` and the
    /// three sentences.
    pub fn text(&self) -> String {
        let mut text = format!("{}:", self.code);
        for sentence in [&self.message, &self.reason, &self.next] {
            if !sentence.is_empty() {
                text.push(' ');
                text.push_str(sentence);
            }
        }
        cut(text, MAX_TEXT_BYTES)
    }

    /// The structured form: `{code, message, reason, next}`, and `details`
    /// when there are any.
    pub fn structured(&self) -> Value {
        let mut object = Map::new();
        object.insert("code".into(), self.code.as_str().into());
        object.insert("message".into(), self.message.clone().into());
        object.insert("reason".into(), self.reason.clone().into());
        object.insert("next".into(), self.next.clone().into());
        if let Some(details) = &self.details {
            object.insert("details".into(), details.clone());
        }
        Value::Object(object)
    }
}

impl fmt::Display for ModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text())
    }
}

impl std::error::Error for ModelError {}

/// `text`, or, when it is longer than `max` bytes, its longest prefix that
/// leaves room for [`TRUNCATED`], cut at a character boundary, and the marker.
fn cut(mut text: String, max: usize) -> String {
    if text.len() <= max {
        return text;
    }
    let mut end = max - TRUNCATED.len();
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text.push_str(TRUNCATED);
    text
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// Replaces one secret, and reports a cut-short start of it.
    struct One(&'static str);

    impl crate::text::Redact for One {
        fn redact(&self, text: &str) -> String {
            text.replace(self.0, "[REDACTED:tok]")
        }

        fn partial_suffix(&self, text: &str) -> usize {
            (1..self.0.len())
                .rev()
                .find(|n| text.ends_with(&self.0[..*n]))
                .unwrap_or(0)
        }
    }

    /// #146: an outside reason is redacted, then fits the text rendering,
    /// wherever a secret falls.
    #[test]
    fn crd_003_an_outside_reason_is_redacted_then_fits_the_text() {
        const SECRET: &str = "tok-CANARY-rvstraddle-0123456789";
        for n in 850..1100 {
            let reason = format!("{} {SECRET}", "0".repeat(n));
            let error = ModelError::with_outside_reason(
                ErrorCode::ToolError,
                "`echo.cut` reported an error.",
                &reason,
                "Check the arguments against the tool's stub (`get_tool`), or try another tool.",
                Some(&One(SECRET)),
            );
            let text = error.text();
            assert!(text.len() <= MAX_TEXT_BYTES, "{n}: {} bytes", text.len());
            for shown in [text.as_str(), error.reason()] {
                assert!(!shown.contains("tok-CANA"), "{n}: {shown}");
            }
            // The rendering is the sentences as they are: no second cut.
            assert_eq!(
                text,
                format!(
                    "tool_error: {} {} {}",
                    error.message(),
                    error.reason(),
                    error.next()
                )
            );
        }
    }

    #[test]
    fn dx_002_codes_are_unique_snake_case() {
        let mut seen = std::collections::HashSet::new();
        for code in ErrorCode::ALL {
            let name = code.as_str();
            assert!(seen.insert(name), "{name} twice");
            assert!(
                name.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "{name}"
            );
            assert_eq!(code.to_string(), name);
        }
    }

    #[test]
    fn dx_002_renders_text_and_structured_content() {
        let error = ModelError::new(
            ErrorCode::Denied,
            "`repo__create_pull_request` is not allowed by rule `no-pull-requests`.",
            "Pull requests need a person.",
            "Do not retry this call; ask the user.",
        )
        .details(json!({"rule": "no-pull-requests"}));

        assert_eq!(
            error.text(),
            "denied: `repo__create_pull_request` is not allowed by rule `no-pull-requests`. \
             Pull requests need a person. Do not retry this call; ask the user."
        );
        assert_eq!(
            error.structured(),
            json!({
                "code": "denied",
                "message": "`repo__create_pull_request` is not allowed by rule `no-pull-requests`.",
                "reason": "Pull requests need a person.",
                "next": "Do not retry this call; ask the user.",
                "details": {"rule": "no-pull-requests"},
            })
        );
    }

    #[test]
    fn dx_002_long_errors_are_cut_at_their_bounds() {
        let long = "é".repeat(100_000);
        let error = ModelError::new(ErrorCode::ProtocolError, &long, &long, &long)
            .details(json!({"message": long}));

        assert!(error.text().len() <= MAX_TEXT_BYTES);
        assert!(error.text().ends_with(TRUNCATED));
        for sentence in [error.message(), error.reason(), error.next()] {
            assert!(sentence.len() <= MAX_TEXT_BYTES);
            assert!(sentence.ends_with(TRUNCATED));
        }
        let details = error.details_value().expect("details");
        let details = details.as_str().expect("cut details are text");
        assert!(details.len() <= MAX_DETAILS_BYTES);
        assert!(details.ends_with(TRUNCATED));
        assert_eq!(error.text(), error.clone().text(), "deterministic");
    }
}
