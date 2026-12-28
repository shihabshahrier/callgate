//! Result normalization (TYP-003; interface.md, "Result normalization"): what
//! a script, or a `call_tool` caller, gets back from a tool.

use std::sync::Arc;

use base64::Engine as _;
use callgate_proto::private_key::private_key;
use callgate_proto::text::{Redact, redact_and_cut_chars};
use rmcp::model::CallToolResult;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::bounds::{MAX_SCHEMA_CONTAINERS, check_bounds, count_containers};
use crate::checks::{CheckPath, Refusals, SchemaCheck, SchemaOutcome, schema_hash, within_cost};

/// Characters of a tool's error message that are kept (#39); a longer
/// message is cut and marked.
pub const MAX_ERROR_CHARS: usize = 2_000;
/// What follows a cut error message.
const TRUNCATED: &str = " … [truncated]";
/// The message of an error result that has no text.
const NO_MESSAGE: &str = "the tool reported an error without a message";

/// A normalized tool result.
#[derive(Debug, Clone, PartialEq)]
pub enum Normalized {
    /// What the call returned.
    Value(Value),
    /// The tool reported an error (`isError: true`), with its message.
    ToolError {
        /// The tool's own message, redacted when a redactor is given, then
        /// cut at [`MAX_ERROR_CHARS`] characters and marked.
        message: String,
    },
}

/// What a downstream server answers a call with: [`normalize`] reads it.
impl callgate_proto::UntrustedParser for Normalized {}

/// Normalizes `result`, a `tools/call` result of a tool with no output
/// schema, in this order:
///
/// 1. `isError: true` is a [`Normalized::ToolError`] with the text blocks as
///    its message.
/// 2. `structuredContent` is the value. (For a tool with an output schema,
///    only when it is valid against it: [`OutputSchemas::normalize`].)
/// 3. One text block holding a JSON object or array is parsed. Other text,
///    scalars included, stays text.
/// 4. Otherwise: no content is `null`; text blocks join with `\n`; a mix
///    becomes a list of parts, where images, audio and blobs are described
///    (`type`, `mime_type`, `size`, `sha256`) and never passed on.
pub fn normalize(result: &CallToolResult) -> Normalized {
    normalize_vouched(result, true, None)
}

/// [`normalize`], with a tool error's message redacted with `redact` before
/// it is cut, and the start of a secret at the cut dropped (CRD-003, #146):
/// what callgate shows a model or a script. Values are left as they are;
/// the caller redacts them whole.
pub fn normalize_redacted(result: &CallToolResult, redact: Option<&dyn Redact>) -> Normalized {
    normalize_vouched(result, true, redact)
}

/// The normalizer, with `vouched` saying whether `structuredContent` may be
/// the value (step 2).
fn normalize_vouched(
    result: &CallToolResult,
    vouched: bool,
    redact: Option<&dyn Redact>,
) -> Normalized {
    // The wire shape: independent of how the SDK models content.
    let blocks = match serde_json::to_value(&result.content) {
        Ok(Value::Array(blocks)) => blocks,
        _ => Vec::new(),
    };
    if result.is_error == Some(true) {
        return Normalized::ToolError {
            message: error_message(&blocks, redact),
        };
    }
    if let Some(structured) = &result.structured_content
        && vouched
    {
        return Normalized::Value(structured.clone());
    }
    Normalized::Value(content_value(&blocks))
}

/// A result's `structuredContent` checked against its tool's output schema,
/// in a schema worker ([`SchemaCheck`]; #347, ADR-019).
pub struct OutputSchemas {
    checker: Arc<dyn SchemaCheck>,
    refused: Refusals,
}

impl std::fmt::Debug for OutputSchemas {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutputSchemas")
            .field("checker", &self.checker)
            .finish_non_exhaustive()
    }
}

impl OutputSchemas {
    /// Checks made by `checker`.
    pub fn new(checker: Arc<dyn SchemaCheck>) -> Self {
        Self {
            checker,
            refused: Refusals::default(),
        }
    }

    /// [`normalize_redacted`] for a tool whose output schema is
    /// `output_schema`: its `structuredContent` is the value only when it is
    /// valid against the schema.
    pub async fn normalize(
        &self,
        result: &CallToolResult,
        output_schema: Option<&Value>,
        redact: Option<&dyn Redact>,
    ) -> Normalized {
        let vouched = match (output_schema, &result.structured_content) {
            (Some(schema), Some(structured)) if result.is_error != Some(true) => {
                self.vouches(schema, structured).await
            }
            _ => true,
        };
        normalize_vouched(result, vouched, redact)
    }

    /// Whether `instance` is valid against output schema `schema`: within
    /// the bounds and the validation budget, compiled (once per worker)
    /// with `format` as its draft asserts it, and checked. Anything else (a
    /// schema that does not compile, a limit passed, a failure) vouches for
    /// nothing (R3 of the review of #338; #347).
    pub async fn vouches(&self, schema: &Value, instance: &Value) -> bool {
        self.vouches_for("", schema, instance).await
    }

    /// [`vouches`](Self::vouches), for a result of a tool of `server` (F7
    /// of the review of #372).
    pub async fn vouches_for(&self, server: &str, schema: &Value, instance: &Value) -> bool {
        matches!(self.vouch_for(server, schema, instance).await, Vouch::Yes)
    }

    /// Whether `schema` vouches for `instance`, a result of a tool of
    /// `server`; when the schema is refused, or the check itself could not
    /// be made, why (F9 of the review of #372): a bound the schema is past,
    /// the library's reason, the limit the schema worker passed, or how it
    /// failed. What the worker or the library wrote is escaped as untrusted
    /// text (item 5 of the architect's re-check on #372).
    pub async fn vouch_for(&self, server: &str, schema: &Value, instance: &Value) -> Vouch {
        if let Err(over) = check_bounds(schema) {
            return Vouch::Refused(over.to_string());
        }
        let hash = schema_hash(schema);
        if let Some(reason) = self.refused.get(&hash) {
            return Vouch::Refused(reason);
        }
        let containers = count_containers(schema, MAX_SCHEMA_CONTAINERS);
        if within_cost(instance, containers).is_err() {
            return Vouch::No;
        }
        let outcome = self
            .checker
            .check_for(
                server,
                &hash,
                &schema.to_string(),
                true,
                &instance.to_string(),
                CheckPath::Result,
            )
            .await;
        let untrusted = crate::arguments::untrusted_reason;
        match outcome {
            SchemaOutcome::Valid => Vouch::Yes,
            SchemaOutcome::Refused(reason) => {
                let reason = untrusted(&reason);
                self.refused.insert(hash, reason.clone());
                Vouch::Refused(reason)
            }
            SchemaOutcome::CompileFailed(failure) => {
                let reason = untrusted(&crate::arguments::compile_failed(&failure));
                if failure.limit {
                    self.refused.insert(hash, reason.clone());
                }
                Vouch::Unchecked(reason)
            }
            SchemaOutcome::Invalid(_) => Vouch::No,
            SchemaOutcome::CheckFailed(failure) => Vouch::Unchecked(untrusted(&if failure.limit {
                format!(
                    "checking it against its output schema passed the limit of {}",
                    failure.what
                )
            } else {
                format!(
                    "checking it against its output schema failed: {}",
                    failure.what
                )
            })),
        }
    }
}

/// Whether an output schema vouches for a result (F9 of the review of
/// #372).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Vouch {
    /// It is valid against the schema.
    Yes,
    /// It is not, or it is too deep to check against the schema: its
    /// `structuredContent` is not used, as for any invalid one.
    No,
    /// The schema is refused: past a bound callgate checks before compiling
    /// it (#340's counts among them), it does not compile, or a compile of
    /// it passed a limit and is remembered. Not used either; the reason is
    /// the host's to count and say at most once a minute per tool (item 4
    /// of the architect's re-check on #372).
    Refused(String),
    /// The check could not be made (a limit passed, a worker that ended):
    /// not used either, and the reason is the host's to log.
    Unchecked(String),
}

/// The text blocks, joined, redacted, then cut at [`MAX_ERROR_CHARS`] with
/// a marker.
fn error_message(blocks: &[Value], redact: Option<&dyn Redact>) -> String {
    let texts: Vec<&str> = blocks.iter().filter_map(block_text).collect();
    let message = texts.join("\n");
    if message.is_empty() {
        return NO_MESSAGE.to_owned();
    }
    let marker = TRUNCATED.chars().count();
    redact_and_cut_chars(&message, MAX_ERROR_CHARS + marker, TRUNCATED, redact)
}

fn content_value(blocks: &[Value]) -> Value {
    let texts: Option<Vec<&str>> = blocks.iter().map(block_text).collect();
    match texts {
        _ if blocks.is_empty() => Value::Null,
        Some(texts) if texts.len() == 1 => {
            parse_structure(texts[0]).unwrap_or_else(|| Value::String(texts[0].to_owned()))
        }
        Some(texts) => Value::String(texts.join("\n")),
        None => Value::Array(blocks.iter().map(part).collect()),
    }
}

/// The text of a text block.
fn block_text(block: &Value) -> Option<&str> {
    (block["type"] == "text")
        .then(|| block["text"].as_str())
        .flatten()
}

/// `text` as a JSON object or array, when that is all it holds (whitespace
/// around it allowed): the normalizer's rule for JSON held in text, which
/// redaction follows too. serde_json's nesting limit makes very deep text
/// fail to parse, so it stays text; so does a text with a key serde_json
/// keeps for itself, which can read as another value than it writes (#588).
pub fn parse_structure(text: &str) -> Option<Value> {
    let trimmed = text.trim();
    if !(trimmed.starts_with('{') || trimmed.starts_with('[')) {
        return None;
    }
    if private_key(trimmed.as_bytes()).is_some() {
        return None;
    }
    serde_json::from_str::<Value>(trimmed)
        .ok()
        .filter(|value| value.is_object() || value.is_array())
}

/// One content block as a part of a mixed result, without any bytes.
fn part(block: &Value) -> Value {
    match block["type"].as_str() {
        Some("text") => json!({"type": "text", "text": block["text"]}),
        Some(kind @ ("image" | "audio")) => {
            described(kind, None, &block["mimeType"], &block["data"])
        }
        Some("resource") => {
            let resource = &block["resource"];
            match resource.get("text") {
                Some(text) => {
                    let mut out = Map::new();
                    out.insert("type".into(), json!("resource"));
                    out.insert("uri".into(), resource["uri"].clone());
                    if let Some(mime) = resource.get("mimeType") {
                        out.insert("mime_type".into(), mime.clone());
                    }
                    out.insert("text".into(), text.clone());
                    Value::Object(out)
                }
                None => described(
                    "resource",
                    Some(&resource["uri"]),
                    &resource["mimeType"],
                    &resource["blob"],
                ),
            }
        }
        Some("resource_link") => json!({
            "type": "resource_link",
            "uri": block["uri"],
            "name": block["name"],
        }),
        other => json!({"type": other.unwrap_or("unknown")}),
    }
}

/// A binary block described by its size and SHA-256, never its bytes.
fn described(kind: &str, uri: Option<&Value>, mime: &Value, data: &Value) -> Value {
    let mut out = Map::new();
    out.insert("type".into(), json!(kind));
    if let Some(uri) = uri {
        out.insert("uri".into(), uri.clone());
    }
    if !mime.is_null() {
        out.insert("mime_type".into(), mime.clone());
    }
    let bytes = data
        .as_str()
        .and_then(|data| base64::engine::general_purpose::STANDARD.decode(data).ok());
    match bytes {
        Some(bytes) => {
            out.insert("size".into(), json!(bytes.len()));
            let digest = Sha256::digest(&bytes);
            let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
            out.insert("sha256".into(), json!(hex));
        }
        None => {
            out.insert("invalid".into(), json!("the content is not valid base64"));
        }
    }
    Value::Object(out)
}
