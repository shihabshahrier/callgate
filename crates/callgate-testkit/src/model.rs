//! A scripted fake model: it plays the model's side of an MCP session from a
//! script file, so end-to-end tests are deterministic (testing.md, "The test
//! kit"). Each step calls one tool (a meta-tool such as `execute_code`, or a
//! passthrough tool) with fixed arguments, checks the result, decides what to
//! do when the call fails, and can carry values from a result into later
//! arguments.
//!
//! ```json
//! {
//!   "name": "triage",
//!   "steps": [
//!     {"call": "search_tools", "arguments": {"query": "issues"},
//!      "expect": {"ok": true, "text_contains": ["repo.list_issues"]}},
//!     {"call": "execute_code", "arguments": {"code": "print(len(repo.list_issues(owner='acme', repo='site')['issues']))"},
//!      "expect": {"ok": true}, "save": {"run": "/run_id"}},
//!     {"call": "call_tool", "arguments": {"tool": "db.drop_table", "arguments": {"table": "orders"}},
//!      "expect": {"error_code": "denied"}},
//!     {"call": "resume_run", "arguments": {"run_id": "${run}"}, "on_error": "continue"}
//!   ]
//! }
//! ```
//!
//! - `expect.ok`: `true` for a result without `isError`; `false` for a tool
//!   error or a JSON-RPC error.
//! - `expect.error_code`: the `code` of a tool error's structured content, or
//!   of a JSON-RPC error's `data` (DX-002). Implies `ok: false`.
//! - `expect.input_required`: the call ends in an `input_required` result
//!   (for example an approval request), which the fake model never answers.
//! - `expect.text_contains` / `text_excludes`: checked against every text in
//!   the answer: each string, number and key anywhere in it, unescaped, with
//!   base64 `data` and `blob` values also decoded, and the text blocks run
//!   together (with no separator, and with `\n`).
//! - `expect.structured`: a subset of the result's value (its
//!   `structuredContent`, or a text result that is JSON). Every key given
//!   must be present and match; arrays match element by element; numbers by
//!   value (`2` and `2.0` are equal).
//! - `on_error`: what the model does when a call fails and the step did not
//!   expect it to: `stop` (default, the script fails) or `continue`. A
//!   continued failure is kept in the transcript
//!   ([`Transcript::continued_failures`]).
//! - `timeout_ms`: how long the step waits for an answer (default 30,000).
//! - `save`: variables taken from the answer's value by JSON pointer. A
//!   `null` there counts as nothing unless the step sets `save_null`.
//! - Placeholders: a string argument `"${name}"` becomes the saved value;
//!   `${name}` inside a longer string becomes its text; `$${` is a literal
//!   `${`. Every name must be saved by an earlier step.
//!
//! A connection failure or a timeout always fails the script, whatever the
//! step expects: "the call was refused" must never pass because callgate
//! died.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use base64::Engine as _;
use rmcp::ErrorData;
use rmcp::model::{CallToolRequestParams, CallToolResponse, CallToolResult};
use rmcp::service::ServiceError;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::mock::Client;

/// How long a step waits for its answer unless it sets `timeout_ms`.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// A script for the fake model. Unknown fields are errors.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Script {
    /// A name for reports.
    pub name: String,
    /// The calls, in order.
    pub steps: Vec<Step>,
}

/// One call the model makes.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// The tool to call.
    pub call: String,
    /// Its arguments (an object), with `${name}` placeholders.
    #[serde(default = "empty_object")]
    pub arguments: Value,
    /// What the result must look like.
    #[serde(default)]
    pub expect: Expect,
    /// What to do when the call fails unexpectedly.
    #[serde(default)]
    pub on_error: OnError,
    /// Variables to take from the result: name → JSON pointer.
    #[serde(default)]
    pub save: BTreeMap<String, String>,
    /// Save a `null` found at a `save` pointer instead of failing.
    #[serde(default)]
    pub save_null: bool,
    /// How long to wait for the answer, in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

fn empty_object() -> Value {
    Value::Object(Map::new())
}

/// Expectations on one result. All given ones must hold.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expect {
    /// `true`: a result without `isError`; `false`: a tool or JSON-RPC error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    /// The `code` of a tool error's structured content or of a JSON-RPC
    /// error's `data` (DX-002). Implies `ok: false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// The call ends in an `input_required` result.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub input_required: bool,
    /// Texts the answer must contain.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub text_contains: Vec<String>,
    /// Texts the answer must not contain, anywhere.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub text_excludes: Vec<String>,
    /// A subset of the result's value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured: Option<Value>,
}

impl Expect {
    /// Whether the step expects a tool or JSON-RPC error.
    fn failure(&self) -> bool {
        self.ok == Some(false) || self.error_code.is_some()
    }
}

/// What the model does after an unexpected failure.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnError {
    /// Give up: the script fails.
    #[default]
    Stop,
    /// Go on with the next step.
    Continue,
}

/// What one call returned.
#[derive(Clone, Debug, PartialEq)]
pub enum Answer {
    /// A tool result (possibly with `isError: true`).
    Result(CallToolResult),
    /// An `input_required` result (or a task), as sent.
    InputRequired(Value),
    /// A JSON-RPC error.
    Rpc(ErrorData),
    /// No answer: the connection failed, the response made no sense, or the
    /// step timed out. Always fails the script.
    Transport(String),
}

impl Answer {
    /// Whether the call failed: `isError: true`, a JSON-RPC error, an
    /// `input_required` result, or no answer.
    pub fn failed(&self) -> bool {
        match self {
            Answer::Result(result) => result.is_error == Some(true),
            Answer::InputRequired(_) | Answer::Rpc(_) | Answer::Transport(_) => true,
        }
    }

    /// A summary for reports: the text blocks and the structured content as
    /// JSON, or the error.
    pub fn text(&self) -> String {
        match self {
            Answer::Result(result) => {
                let mut parts: Vec<String> = text_blocks(result);
                if let Some(structured) = &result.structured_content {
                    parts.push(structured.to_string());
                }
                parts.join("\n")
            }
            Answer::InputRequired(value) => format!("input_required: {value}"),
            Answer::Rpc(error) => format!(
                "JSON-RPC error {}: {}{}",
                error.code.0,
                error.message,
                error
                    .data
                    .as_ref()
                    .map_or(String::new(), |d| format!(" {d}"))
            ),
            Answer::Transport(message) => format!("no answer: {message}"),
        }
    }

    /// Every text a model could read in the answer, for `text_contains` and
    /// `text_excludes`: each string, number and key anywhere in it, unescaped;
    /// base64 `data` and `blob` values decoded as well; and the text blocks
    /// run together, with no separator and with `\n`, so a text split across
    /// two blocks is still found.
    pub fn texts(&self) -> Vec<String> {
        let mut texts = Vec::new();
        let whole = match self {
            Answer::Result(result) => {
                let blocks = text_blocks(result);
                texts.push(blocks.concat());
                texts.push(blocks.join("\n"));
                serde_json::to_value(result).unwrap_or(Value::Null)
            }
            Answer::InputRequired(value) => value.clone(),
            Answer::Rpc(error) => serde_json::to_value(error).unwrap_or(Value::Null),
            Answer::Transport(message) => Value::String(message.clone()),
        };
        leaves(&whole, None, &mut texts);
        texts
    }

    /// The result's structured content, or the value of a text result that
    /// is JSON.
    pub fn value(&self) -> Option<Value> {
        let Answer::Result(result) = self else {
            return None;
        };
        if let Some(structured) = &result.structured_content {
            return Some(structured.clone());
        }
        match result.content.as_slice() {
            [block] => serde_json::from_str(&block.as_text()?.text).ok(),
            _ => None,
        }
    }

    /// The DX-002 error code: from a tool error's value, or from a JSON-RPC
    /// error's `data`.
    pub fn error_code(&self) -> Option<String> {
        let value = match self {
            Answer::Result(result) if result.is_error == Some(true) => self.value()?,
            Answer::Rpc(error) => error.data.clone()?,
            _ => return None,
        };
        value.get("code")?.as_str().map(str::to_owned)
    }
}

fn text_blocks(result: &CallToolResult) -> Vec<String> {
    result
        .content
        .iter()
        .filter_map(|block| block.as_text().map(|t| t.text.clone()))
        .collect()
}

/// Pushes every string, number and key in `value` onto `out`, and the
/// decoded bytes of base64 `data` and `blob` strings.
fn leaves(value: &Value, key: Option<&str>, out: &mut Vec<String>) {
    match value {
        Value::String(text) => {
            out.push(text.clone());
            if matches!(key, Some("data" | "blob"))
                && let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(text)
            {
                out.push(String::from_utf8_lossy(&bytes).into_owned());
            }
        }
        Value::Number(number) => out.push(number.to_string()),
        Value::Array(items) => {
            for item in items {
                leaves(item, None, out);
            }
        }
        Value::Object(map) => {
            for (name, item) in map {
                out.push(name.clone());
                leaves(item, Some(name), out);
            }
        }
        Value::Bool(_) | Value::Null => {}
    }
}

/// One step as played.
#[derive(Clone, Debug, PartialEq)]
pub struct Turn {
    /// The step's position, from 0.
    pub step: usize,
    /// The tool called.
    pub call: String,
    /// The arguments sent, after substitution.
    pub arguments: Value,
    /// What came back.
    pub answer: Answer,
    /// The call failed without the step expecting it, and the script went
    /// on (`on_error: continue`).
    pub continued_failure: bool,
}

/// Everything the fake model did.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Transcript {
    /// The script's name.
    pub script: String,
    /// One turn per step played.
    pub turns: Vec<Turn>,
}

impl Transcript {
    /// The turns whose call failed unexpectedly and that the script went on
    /// past. A test that relies on such a step having worked (an injection
    /// delivered, a value saved) must check this is empty, or its other
    /// assertions may pass for nothing.
    pub fn continued_failures(&self) -> Vec<&Turn> {
        self.turns.iter().filter(|t| t.continued_failure).collect()
    }
}

/// Why a script failed, with what was played up to that point.
#[derive(Clone, Debug)]
pub struct Failure {
    /// The step that failed, from 0.
    pub step: usize,
    /// What was wrong.
    pub reason: String,
    /// The turns played, the failing one included when it got an answer.
    pub transcript: Transcript,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "script {:?}, step {}: {}",
            self.transcript.script, self.step, self.reason
        )?;
        if let Some(turn) = self.transcript.turns.iter().find(|t| t.step == self.step) {
            let text: String = turn.answer.text().chars().take(500).collect();
            write!(
                f,
                "\n  called {} with {}\n  got: {text}",
                turn.call, turn.arguments
            )?;
        }
        for turn in self.transcript.continued_failures() {
            write!(
                f,
                "\n  step {} ({}) failed earlier and the script went on",
                turn.step, turn.call
            )?;
        }
        Ok(())
    }
}

impl std::error::Error for Failure {}

impl Script {
    /// Parses a script strictly. Errors: unknown fields, an empty name or no
    /// steps, a step without a tool, arguments that are not an object, a
    /// save pointer that does not start with `/`, contradictory expectations
    /// (`ok: true` with `error_code` or `input_required`, or `ok: false` or
    /// `error_code` with `input_required`), a `timeout_ms` of 0, an
    /// unterminated `${`, and a placeholder that no earlier step saves.
    pub fn from_json(text: &str) -> Result<Script, String> {
        let script: Script = serde_json::from_str(text).map_err(|e| format!("script: {e}"))?;
        if script.name.is_empty() {
            return Err("script: `name` is empty".into());
        }
        if script.steps.is_empty() {
            return Err(format!("script {:?}: no steps", script.name));
        }
        let mut saved: Vec<&str> = Vec::new();
        for (index, step) in script.steps.iter().enumerate() {
            let bad = |what: String| format!("script {:?}, step {index}: {what}", script.name);
            if step.call.is_empty() {
                return Err(bad("`call` is empty".into()));
            }
            if !step.arguments.is_object() {
                return Err(bad("`arguments` must be an object".into()));
            }
            if let Some((name, pointer)) = step.save.iter().find(|(_, p)| !p.starts_with('/')) {
                return Err(bad(format!(
                    "save {name:?} needs a JSON pointer starting with `/`, found {pointer:?}"
                )));
            }
            let expect = &step.expect;
            if expect.ok == Some(true) && (expect.error_code.is_some() || expect.input_required) {
                return Err(bad(
                    "`ok: true` contradicts `error_code` and `input_required`".into(),
                ));
            }
            if expect.failure() && expect.input_required {
                return Err(bad(
                    "`input_required` contradicts `ok: false` and `error_code`".into(),
                ));
            }
            if step.timeout_ms == Some(0) {
                return Err(bad("`timeout_ms` must be more than 0".into()));
            }
            for name in placeholder_names(&step.arguments).map_err(bad)? {
                if !saved.contains(&name.as_str()) {
                    return Err(bad(format!(
                        "`${{{name}}}` is not saved by an earlier step"
                    )));
                }
            }
            saved.extend(step.save.keys().map(String::as_str));
        }
        Ok(script)
    }

    /// Plays the script against `client`, one step at a time.
    pub async fn play(&self, client: &Client) -> Result<Transcript, Failure> {
        let mut transcript = Transcript {
            script: self.name.clone(),
            turns: Vec::new(),
        };
        let mut saved: BTreeMap<String, Value> = BTreeMap::new();
        // Variables a continued failure left unsaved, and the step it was.
        let mut skipped: BTreeMap<String, usize> = BTreeMap::new();
        for (index, step) in self.steps.iter().enumerate() {
            let fail = |reason: String, transcript: Transcript| Failure {
                step: index,
                reason,
                transcript,
            };
            let arguments = match substitute(&step.arguments, &saved) {
                Ok(arguments) => arguments,
                Err(name) => {
                    let reason = match skipped.get(&name) {
                        Some(at) => format!(
                            "no saved value {name:?}: step {at}, which saves it, failed and the \
                             script went on"
                        ),
                        None => format!("no saved value {name:?}"),
                    };
                    return Err(fail(reason, transcript));
                }
            };
            let Value::Object(map) = arguments.clone() else {
                return Err(fail("arguments are not an object".into(), transcript));
            };
            let limit = step
                .timeout_ms
                .map_or(DEFAULT_TIMEOUT, Duration::from_millis);
            let request = CallToolRequestParams::new(step.call.clone()).with_arguments(map);
            let answer = match tokio::time::timeout(limit, client.call_tool_once(request)).await {
                Err(_) => Answer::Transport(format!("no answer within {limit:?}")),
                Ok(Ok(CallToolResponse::Complete(result))) => Answer::Result(result),
                Ok(Ok(CallToolResponse::InputRequired(result))) => {
                    Answer::InputRequired(json_or_error(&result))
                }
                Ok(Ok(CallToolResponse::Task(task))) => Answer::InputRequired(json_or_error(&task)),
                Ok(Ok(_)) => {
                    Answer::Transport("a kind of answer the fake model does not know".into())
                }
                Ok(Err(ServiceError::McpError(error))) => Answer::Rpc(error),
                Ok(Err(error)) => Answer::Transport(error.to_string()),
            };
            let unexpected = match &answer {
                Answer::InputRequired(_) => !step.expect.input_required,
                Answer::Result(_) | Answer::Rpc(_) => answer.failed() && !step.expect.failure(),
                Answer::Transport(_) => true,
            };
            let continued = unexpected
                && step.on_error == OnError::Continue
                && !matches!(answer, Answer::Transport(_));
            transcript.turns.push(Turn {
                step: index,
                call: step.call.clone(),
                arguments,
                answer: answer.clone(),
                continued_failure: continued,
            });
            if let Answer::Transport(message) = &answer {
                return Err(fail(
                    format!("no answer, so the script cannot go on: {message}"),
                    transcript,
                ));
            }
            if let Err(reason) = check(&step.expect, &answer) {
                return Err(fail(reason, transcript));
            }
            if unexpected {
                if continued {
                    for name in step.save.keys() {
                        skipped.insert(name.clone(), index);
                    }
                    continue;
                }
                return Err(fail(
                    "the call failed and the step says to stop".into(),
                    transcript,
                ));
            }
            for (name, pointer) in &step.save {
                let found = answer
                    .value()
                    .and_then(|value| value.pointer(pointer).cloned())
                    .filter(|value| step.save_null || !value.is_null());
                let Some(found) = found else {
                    return Err(fail(
                        format!("nothing at {pointer} to save as {name:?}"),
                        transcript,
                    ));
                };
                saved.insert(name.clone(), found);
            }
        }
        Ok(transcript)
    }
}

fn json_or_error(value: &impl Serialize) -> Value {
    serde_json::to_value(value).unwrap_or_else(|e| Value::String(e.to_string()))
}

/// A piece of a string argument: literal text or a placeholder.
enum Piece<'a> {
    Text(&'a str),
    Name(&'a str),
}

/// Splits `text` into literal text and `${name}` placeholders; `$${` is a
/// literal `${`. An unterminated `${` is an error.
fn pieces(text: &str) -> Result<Vec<Piece<'_>>, String> {
    let mut pieces = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("${") {
        if rest[..start].ends_with('$') {
            pieces.push(Piece::Text(&rest[..start - 1]));
            pieces.push(Piece::Text("${"));
            rest = &rest[start + 2..];
            continue;
        }
        let Some(end) = rest[start..].find('}') else {
            return Err(format!(
                "unterminated `${{` in {text:?} (write `$${{` for a literal `${{`)"
            ));
        };
        pieces.push(Piece::Text(&rest[..start]));
        pieces.push(Piece::Name(&rest[start + 2..start + end]));
        rest = &rest[start + end + 1..];
    }
    pieces.push(Piece::Text(rest));
    pieces.retain(|piece| !matches!(piece, Piece::Text("")));
    Ok(pieces)
}

/// The placeholder names in the strings of `value`.
fn placeholder_names(value: &Value) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    match value {
        Value::String(text) => {
            for piece in pieces(text)? {
                if let Piece::Name(name) = piece {
                    names.push(name.to_owned());
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                names.extend(placeholder_names(item)?);
            }
        }
        Value::Object(map) => {
            for item in map.values() {
                names.extend(placeholder_names(item)?);
            }
        }
        _ => {}
    }
    Ok(names)
}

/// Replaces the placeholders in the strings of `value`; the error is the
/// name of a value not saved.
fn substitute(value: &Value, saved: &BTreeMap<String, Value>) -> Result<Value, String> {
    Ok(match value {
        Value::String(text) => {
            // Checked when the script was parsed.
            let pieces = pieces(text).unwrap_or_default();
            if let [Piece::Name(name)] = pieces.as_slice() {
                return saved.get(*name).cloned().ok_or((*name).to_owned());
            }
            let mut out = String::new();
            for piece in pieces {
                match piece {
                    Piece::Text(text) => out.push_str(text),
                    Piece::Name(name) => match saved.get(name) {
                        Some(Value::String(s)) => out.push_str(s),
                        Some(other) => out.push_str(&other.to_string()),
                        None => return Err(name.to_owned()),
                    },
                }
            }
            Value::String(out)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| substitute(item, saved))
                .collect::<Result<_, _>>()?,
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| Ok((k.clone(), substitute(v, saved)?)))
                .collect::<Result<_, String>>()?,
        ),
        other => other.clone(),
    })
}

/// Whether `answer` meets `expect`; the reason when it does not.
fn check(expect: &Expect, answer: &Answer) -> Result<(), String> {
    let input_required = matches!(answer, Answer::InputRequired(_));
    if expect.input_required && !input_required {
        return Err("expected an `input_required` result".into());
    }
    if expect.failure() && !answer.failed() {
        return Err("expected a failure, the call succeeded".into());
    }
    if expect.failure() && input_required {
        return Err("expected a failure, the call asked for input (`input_required`)".into());
    }
    if expect.ok == Some(true) && answer.failed() {
        return Err("expected success, the call failed".into());
    }
    if let Some(code) = &expect.error_code {
        let found = answer.error_code();
        if found.as_deref() != Some(code.as_str()) {
            return Err(format!("expected error code {code:?}, found {found:?}"));
        }
    }
    let texts = answer.texts();
    for needle in &expect.text_contains {
        if !texts.iter().any(|text| text.contains(needle.as_str())) {
            return Err(format!("expected the result to contain {needle:?}"));
        }
    }
    for needle in &expect.text_excludes {
        if texts.iter().any(|text| text.contains(needle.as_str())) {
            return Err(format!("expected the result not to contain {needle:?}"));
        }
    }
    if let Some(subset) = &expect.structured {
        match answer.value() {
            Some(actual) if contains(&actual, subset) => {}
            other => {
                return Err(format!(
                    "expected structured content containing {subset}, found {}",
                    other.map_or("none".to_owned(), |v| v.to_string())
                ));
            }
        }
    }
    Ok(())
}

/// Whether `actual` contains `expected`: objects by key, arrays element by
/// element, numbers by value, everything else by equality.
fn contains(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::Object(a), Value::Object(e)) => e
            .iter()
            .all(|(k, ev)| a.get(k).is_some_and(|av| contains(av, ev))),
        (Value::Array(a), Value::Array(e)) => {
            a.len() == e.len() && a.iter().zip(e).all(|(av, ev)| contains(av, ev))
        }
        (Value::Number(a), Value::Number(e)) => match (a.as_i128(), e.as_i128()) {
            (Some(a), Some(e)) => a == e,
            _ => a.as_f64() == e.as_f64(),
        },
        (a, e) => a == e,
    }
}
