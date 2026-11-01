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
//!      "expect": {"ok": false, "error_code": "denied"}},
//!     {"call": "resume_run", "arguments": {"run_id": "${run}"}, "on_error": "continue"}
//!   ]
//! }
//! ```
//!
//! - `expect.ok`: `true` for a result without `isError`; `false` for a tool
//!   error or a JSON-RPC error.
//! - `expect.error_code`: the `code` in the error's `structuredContent`
//!   (DX-002).
//! - `expect.text_contains` / `text_excludes`: checked against the result's
//!   text blocks and its `structuredContent` as JSON.
//! - `expect.structured`: a subset of `structuredContent` (every key given
//!   must be present and match; arrays match element by element).
//! - `on_error`: what the model does when a call fails and the step did not
//!   expect it to: `stop` (default, the script fails) or `continue`.
//! - `save`: variables taken from the result by JSON pointer, read from
//!   `structuredContent` or else from a text result that is JSON. A string
//!   argument `"${name}"` becomes the saved value; `${name}` inside a longer
//!   string becomes its text.

use std::collections::BTreeMap;
use std::fmt;

use rmcp::model::{CallToolRequestParams, CallToolResult};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::mock::Client;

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
    /// The `code` of the error's `structuredContent` (DX-002).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// Texts the result must contain.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub text_contains: Vec<String>,
    /// Texts the result must not contain.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub text_excludes: Vec<String>,
    /// A subset of `structuredContent`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured: Option<Value>,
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
    /// A JSON-RPC error or a transport failure, as text.
    Error(String),
}

impl Answer {
    /// Whether the call failed: `isError: true`, or no result at all.
    pub fn failed(&self) -> bool {
        match self {
            Answer::Result(result) => result.is_error == Some(true),
            Answer::Error(_) => true,
        }
    }

    /// Everything a model would read: the text blocks, the structured content
    /// as JSON, or the error message.
    pub fn text(&self) -> String {
        match self {
            Answer::Result(result) => {
                let mut parts: Vec<String> = result
                    .content
                    .iter()
                    .filter_map(|block| block.as_text().map(|t| t.text.clone()))
                    .collect();
                if let Some(structured) = &result.structured_content {
                    parts.push(structured.to_string());
                }
                parts.join("\n")
            }
            Answer::Error(message) => message.clone(),
        }
    }

    /// The structured content, or the value of a text result that is JSON.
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
}

/// Everything the fake model did.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Transcript {
    /// The script's name.
    pub script: String,
    /// One turn per step played.
    pub turns: Vec<Turn>,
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
        Ok(())
    }
}

impl std::error::Error for Failure {}

impl Script {
    /// Parses a script strictly: unknown fields, an empty name or no steps,
    /// a step without a tool, arguments that are not an object, and a save
    /// pointer that does not start with `/` are errors.
    pub fn from_json(text: &str) -> Result<Script, String> {
        let script: Script = serde_json::from_str(text).map_err(|e| format!("script: {e}"))?;
        if script.name.is_empty() {
            return Err("script: `name` is empty".into());
        }
        if script.steps.is_empty() {
            return Err(format!("script {:?}: no steps", script.name));
        }
        for (index, step) in script.steps.iter().enumerate() {
            if step.call.is_empty() {
                return Err(format!(
                    "script {:?}, step {index}: `call` is empty",
                    script.name
                ));
            }
            if !step.arguments.is_object() {
                return Err(format!(
                    "script {:?}, step {index}: `arguments` must be an object",
                    script.name
                ));
            }
            if let Some((name, pointer)) = step.save.iter().find(|(_, p)| !p.starts_with('/')) {
                return Err(format!(
                    "script {:?}, step {index}: save {name:?} needs a JSON pointer starting with `/`, found {pointer:?}",
                    script.name
                ));
            }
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
        for (index, step) in self.steps.iter().enumerate() {
            let fail = |reason: String, transcript: Transcript| Failure {
                step: index,
                reason,
                transcript,
            };
            let arguments = match substitute(&step.arguments, &saved) {
                Ok(arguments) => arguments,
                Err(reason) => return Err(fail(reason, transcript)),
            };
            let Value::Object(map) = arguments.clone() else {
                return Err(fail("arguments are not an object".into(), transcript));
            };
            let answer = match client
                .call_tool(CallToolRequestParams::new(step.call.clone()).with_arguments(map))
                .await
            {
                Ok(result) => Answer::Result(result),
                Err(error) => Answer::Error(error.to_string()),
            };
            transcript.turns.push(Turn {
                step: index,
                call: step.call.clone(),
                arguments,
                answer: answer.clone(),
            });
            if let Err(reason) = check(&step.expect, &answer) {
                return Err(fail(reason, transcript));
            }
            if answer.failed() && step.expect.ok != Some(false) {
                match step.on_error {
                    OnError::Stop => {
                        return Err(fail(
                            "the call failed and the step says to stop".into(),
                            transcript,
                        ));
                    }
                    OnError::Continue => continue,
                }
            }
            for (name, pointer) in &step.save {
                let found = answer
                    .value()
                    .and_then(|value| value.pointer(pointer).cloned());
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

/// Replaces `${name}` placeholders in the strings of `value`.
fn substitute(value: &Value, saved: &BTreeMap<String, Value>) -> Result<Value, String> {
    Ok(match value {
        Value::String(text) => {
            if let Some(name) = text.strip_prefix("${").and_then(|t| t.strip_suffix('}'))
                && !name.contains("${")
            {
                return saved
                    .get(name)
                    .cloned()
                    .ok_or_else(|| format!("no saved value {name:?}"));
            }
            let mut out = String::new();
            let mut rest = text.as_str();
            while let Some(start) = rest.find("${") {
                let Some(end) = rest[start..].find('}') else {
                    break;
                };
                let name = &rest[start + 2..start + end];
                let value = saved
                    .get(name)
                    .ok_or_else(|| format!("no saved value {name:?}"))?;
                out.push_str(&rest[..start]);
                match value {
                    Value::String(s) => out.push_str(s),
                    other => out.push_str(&other.to_string()),
                }
                rest = &rest[start + end + 1..];
            }
            out.push_str(rest);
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
    if let Some(ok) = expect.ok
        && ok == answer.failed()
    {
        return Err(if ok {
            "expected success, the call failed".into()
        } else {
            "expected a failure, the call succeeded".into()
        });
    }
    if let Some(code) = &expect.error_code {
        let found = answer
            .value()
            .and_then(|v| v.get("code").and_then(Value::as_str).map(str::to_owned));
        if found.as_deref() != Some(code.as_str()) {
            return Err(format!("expected error code {code:?}, found {found:?}"));
        }
    }
    let text = answer.text();
    for needle in &expect.text_contains {
        if !text.contains(needle.as_str()) {
            return Err(format!("expected the result to contain {needle:?}"));
        }
    }
    for needle in &expect.text_excludes {
        if text.contains(needle.as_str()) {
            return Err(format!("expected the result not to contain {needle:?}"));
        }
    }
    if let Some(subset) = &expect.structured {
        let structured = match answer {
            Answer::Result(result) => result.structured_content.clone(),
            Answer::Error(_) => None,
        };
        match structured {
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
/// element, everything else by equality.
fn contains(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::Object(a), Value::Object(e)) => e
            .iter()
            .all(|(k, ev)| a.get(k).is_some_and(|av| contains(av, ev))),
        (Value::Array(a), Value::Array(e)) => {
            a.len() == e.len() && a.iter().zip(e).all(|(av, ev)| contains(av, ev))
        }
        (a, e) => a == e,
    }
}
