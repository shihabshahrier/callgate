//! Result normalization (TYP-003; interface.md, "Result normalization"): what
//! a script, or a `call_tool` caller, gets back from a tool.

use base64::Engine as _;
use callgate_proto::text::{Redact, redact_and_cut_chars};
use rmcp::model::CallToolResult;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

/// Characters of a tool's error message that are kept (#39); a longer
/// message is cut and marked.
pub const MAX_ERROR_CHARS: usize = 2_000;
/// What follows a cut error message.
const TRUNCATED: &str = " … [truncated]";
/// The message of an error result that has no text.
const NO_MESSAGE: &str = "the tool reported an error without a message";
/// Largest compiled `pattern` regex a tool's schema may use (input or
/// output), and the most its lazy DFA may cache: 256 KiB (#340, the
/// architect's ruling of 05:06, point 3). Every realistic pattern measured
/// compiles at half that; 256 of the largest that fit compile in about
/// 0.3 s and 125 MiB.
pub(crate) const MAX_PATTERN_BYTES: usize = 256 * 1024;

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

/// Normalizes `result`, a `tools/call` result of a tool whose output schema
/// is `output_schema`, in this order:
///
/// 1. `isError: true` is a [`Normalized::ToolError`] with the text blocks as
///    its message.
/// 2. `structuredContent` is the value when it is valid against
///    `output_schema`, or when there is none. A schema that cannot be
///    compiled (a remote `$ref`, which is never fetched) vouches for nothing.
/// 3. One text block holding a JSON object or array is parsed. Other text,
///    scalars included, stays text.
/// 4. Otherwise: no content is `null`; text blocks join with `\n`; a mix
///    becomes a list of parts, where images, audio and blobs are described
///    (`type`, `mime_type`, `size`, `sha256`) and never passed on.
pub fn normalize(result: &CallToolResult, output_schema: Option<&Value>) -> Normalized {
    normalize_redacted(result, output_schema, None)
}

/// [`normalize`], with a tool error's message redacted with `redact` before
/// it is cut, and the start of a secret at the cut dropped (CRD-003, #146):
/// what callgate shows a model or a script. Values are left as they are;
/// the caller redacts them whole.
pub fn normalize_redacted(
    result: &CallToolResult,
    output_schema: Option<&Value>,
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
        && output_schema.is_none_or(|schema| valid(schema, structured))
    {
        return Normalized::Value(structured.clone());
    }
    Normalized::Value(content_value(&blocks))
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

/// Whether `instance` is valid against `schema`, compiled once, without
/// fetching any reference, with linear-time patterns and within the bound,
/// and checked on a schema thread within the validation budget (#334; R2
/// and R3 of the review of #338). A schema that does not compile, a value
/// over the budget, or a check that fails inside callgate vouches for
/// nothing.
fn valid(schema: &Value, instance: &Value) -> bool {
    crate::compile::output_valid(schema, instance)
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
/// fail to parse, so it stays text.
pub fn parse_structure(text: &str) -> Option<Value> {
    let trimmed = text.trim();
    if !(trimmed.starts_with('{') || trimmed.starts_with('[')) {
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
