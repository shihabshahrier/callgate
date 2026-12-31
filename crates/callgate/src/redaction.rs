//! The secrets callgate has loaded, and redaction of them (CRD-003;
//! data.md, "Redaction"): every value the secret store hands out, and its
//! encodings, become `[REDACTED:<secret name>]` in what reaches the model
//! (results, errors and tool lists) and in the journal.
//!
//! `callgate serve` loads every secret its config refers to before it
//! answers anything. The set can still grow while it runs: a server's
//! `secret:` references are resolved again when it starts, and the store
//! may hand out a new value. So the secret store the dispatcher resolves
//! through is wrapped ([`Recording`]): every value it returns joins the set
//! before it is used, and the redactor is rebuilt.
//!
//! What reaches the model is redacted with the MCP schema in mind (decision
//! on #97): the protocol's own keys, and words from its fixed vocabularies,
//! are never redacted, so a secret equal to `content` or `properties` cannot
//! empty an answer or break a schema. Everything a server supplied is
//! redacted, keys included, and keys that meet once redacted are all kept
//! ([`distinct_keys`]).
//!
//! A panic's message is a log line too (#43): every set of loaded secrets
//! that a command makes with [`LoadedSecrets::shared`] is known to the
//! process while it lives, and [`redact_panic_message`] redacts with all of
//! them, for the command-line tool's panic hook.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, TryLockError, Weak};
use std::time::Duration;

use async_trait::async_trait;
use callgate_journal::SecretValues;
use callgate_mcp::error_result;
use callgate_proto::errors::{ErrorCode, ModelError};
use callgate_secrets::{
    ExposeSecret, Redactor, SecretError, SecretName, SecretStore, SecretString, UserId,
    distinct_keys,
};
use rmcp::model::{CallToolResult, Tool};
use serde_json::{Map, Value};

/// The secret values loaded so far, and a redactor for them.
pub(crate) struct LoadedSecrets {
    inner: Mutex<Inner>,
}

struct Inner {
    secrets: BTreeMap<String, (SecretName, SecretString)>,
    /// The redactor for `secrets`, built at its first use after a value is
    /// added (`None` until then): adding values builds none, so `n` values
    /// cost one build, not `n` (CRD-003).
    redactor: Option<Redactor>,
    /// Bumped whenever a value is added, so what was redacted with fewer
    /// secrets can be redone.
    generation: u64,
    /// The redactors built for this set, for the rows that hold how often
    /// one is built.
    builds: u64,
}

impl Inner {
    /// The redactor for the values held now: the one built since the last
    /// value was added, or one built now, once, over all of them.
    fn built(&mut self) -> Redactor {
        if let Some(redactor) = &self.redactor {
            return redactor.clone();
        }
        let redactor = Redactor::new(
            self.secrets
                .values()
                .map(|(name, value)| (name.clone(), value.clone())),
        );
        self.builds += 1;
        self.redactor = Some(redactor.clone());
        redactor
    }
}

impl fmt::Debug for LoadedSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadedSecrets")
            .field("secrets", &self.lock().secrets.len())
            .finish()
    }
}

impl Default for LoadedSecrets {
    fn default() -> Self {
        Self {
            inner: Mutex::new(Inner {
                secrets: BTreeMap::new(),
                redactor: None,
                generation: 0,
                builds: 0,
            }),
        }
    }
}

/// Every set of loaded secrets alive in this process (#43).
static LIVE: Mutex<Vec<Weak<LoadedSecrets>>> = Mutex::new(Vec::new());

/// The secret values a command holds that no store handed it (#43):
/// `init`'s, moved out of a client's config or resolved from `${VAR}`, and
/// `secrets set`'s, read from stdin. Kept, and redacted from a panic's
/// message, until the process exits: for a command-line tool's command,
/// while it runs.
static HELD: OnceLock<Arc<LoadedSecrets>> = OnceLock::new();

/// Holds `value`, `name`'s, so a panic's message is redacted of it (#43);
/// for a command that holds a secret value no store handed it. The value
/// is kept until the process exits.
pub fn hold_secret(name: &SecretName, value: &SecretString) {
    HELD.get_or_init(LoadedSecrets::shared).add(name, value);
}

/// The test hook `CALLGATE_TEST_PANIC=serving` (#385): in builds with test
/// hooks, a panic 1 s after `serve` began to serve, on the thread that polls
/// this future (`serve`'s main thread), while it reads its client's stdin.
/// With [`test_panic_after`]'s file, the panic waits for that file instead.
/// Elsewhere, and in other builds, it returns at once.
pub async fn test_panic_serving() {
    #[cfg(feature = "test-hooks")]
    if std::env::var_os("CALLGATE_TEST_PANIC").is_some_and(|hook| hook == "serving") {
        if !test_panic_after().await {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        panic!("CALLGATE_TEST_PANIC serving");
    }
}

/// The test hook `CALLGATE_TEST_PANIC_AFTER=<file>` (test-hooks builds,
/// #385): a test hook's panic waits until `<file>` exists, at most
/// 120 s, a bound that only ends a hung run.
/// A stand-in server writes the file once it runs, so a test of the
/// servers' kill has one to kill. The server's group is registered right
/// after its spawn, with no await between, and 100 ms more are given for
/// it. False, at once, when the variable is not set.
#[cfg(feature = "test-hooks")]
pub(crate) async fn test_panic_after() -> bool {
    let Some(file) = std::env::var_os("CALLGATE_TEST_PANIC_AFTER") else {
        return false;
    };
    let file = std::path::PathBuf::from(file);
    let began = std::time::Instant::now();
    while !file.exists() && began.elapsed() < std::time::Duration::from_secs(120) {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    true
}

/// The test hook `CALLGATE_TEST_PANIC=<point>` (#43): in builds with test
/// hooks, a panic at `point` whose message holds `value` plain, base64 with
/// and without padding, and URL-encoded, which the panic hook must redact.
/// Elsewhere it does nothing.
pub fn test_panic(point: &str, value: &str) {
    #[cfg(feature = "test-hooks")]
    if std::env::var_os("CALLGATE_TEST_PANIC").is_some_and(|hook| hook == point) {
        use base64::Engine as _;
        use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
        let url: String = value
            .bytes()
            .map(|byte| {
                if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                    char::from(byte).to_string()
                } else {
                    format!("%{byte:02X}")
                }
            })
            .collect();
        panic!(
            "CALLGATE_TEST_PANIC {point}: {value} {} {} {url}",
            STANDARD.encode(value),
            STANDARD_NO_PAD.encode(value)
        );
    }
    #[cfg(not(feature = "test-hooks"))]
    let _ = (point, value);
}

/// `mutex`, locked, unless it stays held for about 20 ms: a panic can come
/// while this thread holds it, and the panic hook must not wait for itself.
fn lock_soon<T>(mutex: &Mutex<T>) -> Option<MutexGuard<'_, T>> {
    for _ in 0..20 {
        match mutex.try_lock() {
            Ok(guard) => return Some(guard),
            Err(TryLockError::Poisoned(poisoned)) => return Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(1)),
        }
    }
    None
}

/// `text` with every secret value loaded in this process so far, in any of
/// its encodings, redacted: for a panic's message (#43). `None` when a set
/// of secrets stays locked (the panic may have come while it was): then the
/// message is withheld, never printed unredacted.
pub fn redact_panic_message(text: &str) -> Option<String> {
    let live: Vec<Arc<LoadedSecrets>> =
        lock_soon(&LIVE)?.iter().filter_map(Weak::upgrade).collect();
    let mut text = text.to_owned();
    for secrets in live {
        let mut inner = lock_soon(&secrets.inner)?;
        if inner.secrets.is_empty() {
            continue;
        }
        let redactor = inner.built();
        drop(inner);
        text = redactor.redact(&text);
    }
    Some(text)
}

impl LoadedSecrets {
    /// A new, empty set, which [`redact_panic_message`] redacts with while
    /// it lives: every command that loads secrets makes its set so.
    pub(crate) fn shared() -> Arc<Self> {
        let secrets = Arc::new(Self::default());
        let mut live = LIVE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        live.retain(|set| set.strong_count() > 0);
        live.push(Arc::downgrade(&secrets));
        secrets
    }

    /// The test hook `CALLGATE_TEST_PANIC=after_secrets` (#43), once the
    /// command's secrets are loaded: a panic with the first of them.
    pub(crate) fn test_panic_after_loading(&self) {
        #[cfg(feature = "test-hooks")]
        {
            let first = {
                let inner = self.lock();
                inner
                    .secrets
                    .values()
                    .next()
                    .map(|(_, value)| value.expose_secret().to_owned())
            };
            if let Some(value) = first {
                test_panic("after_secrets", &value);
            }
        }
    }

    /// The test hook `CALLGATE_TEST_LOG=after_secrets` (#187), once `serve`
    /// has loaded its secrets: one `warn` event that holds the first of them
    /// in its message, in a `%` field and in a `?` field, which the log
    /// writer must redact whatever it escapes.
    ///
    /// With `CALLGATE_TEST_LOG=numbers` (#774), one for each way a number
    /// reaches a field: the first secret, all digits, as an unsigned, a
    /// signed and a floating-point number, in an array and an object that a
    /// `?` and a `%` field print, and as a string field and a `%` field that
    /// are wholly a number. Each stands beside a value of its kind that
    /// holds no secret, and a boolean.
    pub(crate) fn test_log_after_loading(&self) {
        #[cfg(feature = "test-hooks")]
        let hook = std::env::var_os("CALLGATE_TEST_LOG");
        #[cfg(feature = "test-hooks")]
        if hook
            .as_ref()
            .is_some_and(|hook| hook == "after_secrets" || hook == "numbers")
        {
            let first = {
                let inner = self.lock();
                inner
                    .secrets
                    .values()
                    .next()
                    .map(|(_, value)| value.expose_secret().to_owned())
            };
            if let Some(value) = first {
                if hook.is_some_and(|hook| hook == "numbers") {
                    const WHAT: &str = "CALLGATE_TEST_LOG numbers:";
                    let unsigned: u64 = value.parse().expect("an all-digit secret");
                    let signed: i64 = format!("-{value}").parse().expect("in range");
                    let floating: f64 = value.parse().expect("an all-digit secret");
                    tracing::warn!(
                        held = unsigned,
                        other = 7_u64,
                        flag = true,
                        "{WHAT} unsigned"
                    );
                    tracing::warn!(held = signed, other = -7_i64, flag = true, "{WHAT} signed");
                    tracing::warn!(
                        held = floating,
                        other = 1.5_f64,
                        flag = true,
                        "{WHAT} floating"
                    );
                    tracing::warn!(
                        held = ?[unsigned],
                        other = ?[7_u64],
                        flag = true,
                        "{WHAT} array"
                    );
                    tracing::warn!(
                        held = %format!("{{\"n\":{unsigned}}}"),
                        other = %"{\"n\":7}",
                        flag = true,
                        "{WHAT} object"
                    );
                    tracing::warn!(
                        held = unsigned.to_string().as_str(),
                        other = "7",
                        flag = true,
                        "{WHAT} string"
                    );
                    tracing::warn!(held = %unsigned, other = %7, flag = true, "{WHAT} shown");
                    return;
                }
                tracing::warn!(
                    shown = %value,
                    debugged = ?value,
                    "CALLGATE_TEST_LOG after_secrets: {value}"
                );
            }
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Adds `value` as `name`'s. When it is new, the redactor is built again
    /// at its next use, over every value held then.
    pub(crate) fn add(&self, name: &SecretName, value: &SecretString) {
        let mut inner = self.lock();
        let known = inner
            .secrets
            .get(name.as_str())
            .is_some_and(|(_, old)| old.expose_secret() == value.expose_secret());
        if known {
            return;
        }
        inner
            .secrets
            .insert(name.to_string(), (name.clone(), value.clone()));
        inner.redactor = None;
        inner.generation += 1;
    }

    /// Changes whenever a secret value joins the set: anything redacted
    /// before must be redone.
    pub(crate) fn generation(&self) -> u64 {
        self.lock().generation
    }

    /// The redactor for the secrets loaded now, or `None` while there are
    /// none (nothing to redact, so nothing to copy).
    fn redactor(&self) -> Option<Redactor> {
        let mut inner = self.lock();
        (!inner.secrets.is_empty()).then(|| inner.built())
    }

    /// `text` with every loaded secret redacted.
    pub(crate) fn text(&self, text: &str) -> String {
        match self.redactor() {
            Some(redactor) => redactor.redact(text),
            None => text.to_owned(),
        }
    }

    /// `result` as the model may see it. A result that no longer parses
    /// once redacted is replaced by an error, never passed on unredacted.
    pub(crate) fn result(&self, result: CallToolResult) -> CallToolResult {
        let Some(redactor) = self.redactor() else {
            return result;
        };
        let redacted = serde_json::to_value(&result)
            .ok()
            .map(|value| walk(&redactor, &CALL_RESULT, &value))
            .and_then(|value| serde_json::from_value(value).ok());
        redacted.unwrap_or_else(|| {
            error_result(&ModelError::new(
                ErrorCode::InternalError,
                "callgate could not pass on the tool's answer.",
                "It held a secret value, and could not be shown without it.",
                "Tell the user; callgate's log has the details.",
            ))
        })
    }

    /// `tools` as the model may see them: their names, descriptions and
    /// schemas redacted, the schemas' keywords kept. A tool that no longer
    /// parses once redacted is left out.
    pub(crate) fn tools(&self, tools: Vec<Tool>) -> Vec<Tool> {
        let Some(redactor) = self.redactor() else {
            return tools;
        };
        tools
            .into_iter()
            .filter_map(|tool| {
                let value = serde_json::to_value(&tool).ok()?;
                serde_json::from_value(walk(&redactor, &TOOL, &value)).ok()
            })
            .collect()
    }
}

/// How many bytes at the end of `text` are the start of a loaded secret
/// cut short (#146).
pub(crate) fn partial_suffix(secrets: &LoadedSecrets, text: &str) -> usize {
    callgate_mcp::LineRedactor::partial_suffix(secrets, text)
}

impl callgate_mcp::LineRedactor for LoadedSecrets {
    fn redact(&self, line: &str) -> String {
        self.text(line)
    }

    fn partial_prefix(&self, text: &str) -> usize {
        self.redactor()
            .map_or(0, |redactor| redactor.partial_prefix(text))
    }

    fn partial_suffix(&self, text: &str) -> usize {
        self.redactor()
            .map_or(0, |redactor| redactor.partial_suffix(text))
    }

    fn number_holds_secret(&self, number: f64) -> bool {
        let (Some(redactor), Some(number)) =
            (self.redactor(), serde_json::Number::from_f64(number))
        else {
            return false;
        };
        redactor.number_holds_secret(&number)
    }
}

impl SecretValues for LoadedSecrets {
    fn redact(&self, value: &Value) -> Value {
        match self.redactor() {
            Some(redactor) => redactor.redact_json(value),
            None => value.clone(),
        }
    }

    fn partial_suffix(&self, text: &str) -> usize {
        self.redactor()
            .map_or(0, |redactor| redactor.partial_suffix(text))
    }

    fn redact_keyed(&self, value: &Value) -> (Value, Vec<String>) {
        let keys: Vec<&str> = match value {
            Value::Object(map) => map.keys().map(String::as_str).collect(),
            _ => Vec::new(),
        };
        // One redactor for both, so the names are the redaction's.
        match self.redactor() {
            Some(redactor) => (redactor.redact_json(value), redactor.shown_keys(&keys)),
            None => (value.clone(), keys.into_iter().map(str::to_owned).collect()),
        }
    }
}

// --- the protocol's parts of an answer ------------------------------------------------

/// How a part of an MCP answer is redacted.
enum Shape {
    /// Supplied by the server: every key and string redacted.
    Data,
    /// A protocol object: these keys are the protocol's, each with a value
    /// of the shape given. Any other key, and its value, is data.
    Object(&'static [(&'static str, Shape)]),
    /// An object whose keys the server chose (redacted), each with a value
    /// of this shape.
    Named(&'static Shape),
    /// A list of values of this shape.
    List(&'static Shape),
    /// A word from a fixed vocabulary, or a list of them: kept if it is one
    /// of these, else data.
    Word(&'static [&'static str]),
    /// A JSON Schema: its keywords are the protocol's, the names and values
    /// in it the server's.
    Schema,
    /// A text block's text: data, and when it is wholly one JSON object or
    /// array (the normalizer's rule), that JSON redacted as JSON, so a
    /// server that mirrors `structuredContent` in its text shows there what
    /// `structuredContent` hides (R1 of the architect's review of #293).
    /// Prose is matched as text.
    JsonText,
}

use Shape::{Data, JsonText, List, Named, Object, Schema, Word};

/// `CallToolResult` (MCP 2025-11-25, and the `resultType` of multi-round-trip
/// requests).
const CALL_RESULT: Shape = Object(&[
    ("resultType", Word(&["complete", "input_required", "task"])),
    ("content", List(&CONTENT_BLOCK)),
    ("structuredContent", Data),
    ("isError", Data),
    ("_meta", Data),
]);

/// A content block: text, image, audio, an embedded resource, or a resource
/// link.
const CONTENT_BLOCK: Shape = Object(&[
    (
        "type",
        Word(&["text", "image", "audio", "resource", "resource_link"]),
    ),
    ("text", JsonText),
    ("data", Data),
    ("mimeType", Data),
    ("resource", RESOURCE_CONTENTS),
    ("uri", Data),
    ("name", Data),
    ("title", Data),
    ("description", Data),
    ("size", Data),
    ("icons", List(&ICON)),
    ("annotations", ANNOTATIONS),
    ("_meta", Data),
]);

/// An embedded resource's contents, as text or a blob.
const RESOURCE_CONTENTS: Shape = Object(&[
    ("uri", Data),
    ("mimeType", Data),
    ("text", Data),
    ("blob", Data),
    ("_meta", Data),
]);

const ANNOTATIONS: Shape = Object(&[
    ("audience", Word(&["user", "assistant"])),
    ("priority", Data),
    ("lastModified", Data),
]);

const ICON: Shape = Object(&[
    ("src", Data),
    ("mimeType", Data),
    ("sizes", Data),
    ("theme", Word(&["light", "dark"])),
]);

/// A tool, as `tools/list` gives it.
const TOOL: Shape = Object(&[
    ("name", Data),
    ("title", Data),
    ("description", Data),
    ("inputSchema", Schema),
    ("outputSchema", Schema),
    ("annotations", TOOL_ANNOTATIONS),
    ("icons", List(&ICON)),
    ("_meta", Data),
]);

const TOOL_ANNOTATIONS: Shape = Object(&[
    ("title", Data),
    ("readOnlyHint", Data),
    ("destructiveHint", Data),
    ("idempotentHint", Data),
    ("openWorldHint", Data),
]);

/// JSON Schema keywords (2020-12, and draft 7's) whose value is a schema.
const SCHEMA_KEYWORDS: &[&str] = &[
    "items",
    "additionalItems",
    "additionalProperties",
    "unevaluatedItems",
    "unevaluatedProperties",
    "propertyNames",
    "contains",
    "not",
    "if",
    "then",
    "else",
    "contentSchema",
];

/// Keywords whose value is a list of schemas.
const SCHEMA_LIST_KEYWORDS: &[&str] = &["allOf", "anyOf", "oneOf", "prefixItems"];

/// Keywords whose value maps names the server chose to schemas.
const SCHEMA_NAMED_KEYWORDS: &[&str] = &[
    "properties",
    "patternProperties",
    "$defs",
    "definitions",
    "dependentSchemas",
];

/// The other keywords: the keyword stays, its value is the server's.
const SCHEMA_DATA_KEYWORDS: &[&str] = &[
    "$schema",
    "$id",
    "$ref",
    "$anchor",
    "$dynamicRef",
    "$dynamicAnchor",
    "$vocabulary",
    "$comment",
    "title",
    "description",
    "default",
    "examples",
    "deprecated",
    "readOnly",
    "writeOnly",
    "enum",
    "const",
    "required",
    "dependentRequired",
    "dependencies",
    "format",
    "pattern",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "multipleOf",
    "minItems",
    "maxItems",
    "uniqueItems",
    "minContains",
    "maxContains",
    "minProperties",
    "maxProperties",
    "contentEncoding",
    "contentMediaType",
];

/// The shape of the value of the schema keyword `key`, or `None` when `key`
/// is not a keyword.
fn schema_keyword(key: &str) -> Option<&'static Shape> {
    const JSON_TYPES: Shape = Word(&[
        "null", "boolean", "object", "array", "number", "string", "integer",
    ]);
    const SCHEMAS: Shape = List(&Schema);
    const NAMED_SCHEMAS: Shape = Named(&Schema);
    if key == "type" {
        Some(&JSON_TYPES)
    } else if SCHEMA_KEYWORDS.contains(&key) {
        Some(&Schema)
    } else if SCHEMA_LIST_KEYWORDS.contains(&key) {
        Some(&SCHEMAS)
    } else if SCHEMA_NAMED_KEYWORDS.contains(&key) {
        Some(&NAMED_SCHEMAS)
    } else if SCHEMA_DATA_KEYWORDS.contains(&key) {
        Some(&Data)
    } else {
        None
    }
}

/// `value`, of `shape`, redacted. A value that is not of its shape is data.
fn walk(redactor: &Redactor, shape: &'static Shape, value: &Value) -> Value {
    match (shape, value) {
        (Object(fields), Value::Object(map)) => object(redactor, map, |key| {
            fields
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, field)| field)
        }),
        (Schema, Value::Object(map)) => object(redactor, map, schema_keyword),
        // `items` as a list of schemas (draft 7).
        (Schema, Value::Array(items)) | (List(_), Value::Array(items)) => {
            let item = if let List(item) = shape {
                item
            } else {
                &Schema
            };
            Value::Array(items.iter().map(|v| walk(redactor, item, v)).collect())
        }
        (Named(item), Value::Object(map)) => Value::Object(distinct_keys(
            map.iter()
                .map(|(key, v)| (key.clone(), redactor.redact(key), walk(redactor, item, v)))
                .collect(),
        )),
        (Word(words), Value::String(word)) if words.contains(&word.as_str()) => value.clone(),
        (Word(_), Value::Array(items)) => {
            Value::Array(items.iter().map(|v| walk(redactor, shape, v)).collect())
        }
        (JsonText, Value::String(text)) => match callgate_catalog::parse_structure(text) {
            // Replaced only when redaction changed it, so JSON with no
            // secret keeps its own formatting.
            Some(json) => match redactor.redact_json(&json) {
                redacted if redacted != json => Value::String(redacted.to_string()),
                _ => redactor.redact_json(value),
            },
            None => redactor.redact_json(value),
        },
        _ => redactor.redact_json(value),
    }
}

/// `map` with the keys `protocol` knows kept, each value walked as the shape
/// it gives, and every other key and value redacted as data.
fn object(
    redactor: &Redactor,
    map: &Map<String, Value>,
    protocol: impl Fn(&str) -> Option<&'static Shape>,
) -> Value {
    Value::Object(distinct_keys(
        map.iter()
            .map(|(key, value)| match protocol(key) {
                Some(shape) => (key.clone(), key.clone(), walk(redactor, shape, value)),
                None => (
                    key.clone(),
                    redactor.redact(key),
                    redactor.redact_json(value),
                ),
            })
            .collect(),
    ))
}

/// A secret store that adds every value it hands out to a
/// [`LoadedSecrets`], before the caller can use it.
pub(crate) struct Recording {
    inner: Arc<dyn SecretStore>,
    loaded: Arc<LoadedSecrets>,
}

impl Recording {
    pub(crate) fn new(inner: Arc<dyn SecretStore>, loaded: Arc<LoadedSecrets>) -> Self {
        Self { inner, loaded }
    }
}

#[async_trait]
impl SecretStore for Recording {
    async fn get(
        &self,
        name: &SecretName,
        user: Option<&UserId>,
    ) -> Result<SecretString, SecretError> {
        let value = self.inner.get(name, user).await?;
        self.loaded.add(name, &value);
        Ok(value)
    }

    async fn put(
        &self,
        name: &SecretName,
        user: Option<&UserId>,
        value: SecretString,
    ) -> Result<(), SecretError> {
        self.loaded.add(name, &value);
        self.inner.put(name, user, value).await
    }

    async fn delete(&self, name: &SecretName, user: Option<&UserId>) -> Result<(), SecretError> {
        self.inner.delete(name, user).await
    }

    fn backend(&self) -> &'static str {
        self.inner.backend()
    }
}

#[cfg(test)]
mod tests {
    use callgate_secrets::EnvStore;
    use rmcp::model::ContentBlock;

    use super::*;

    /// CRD-003: adding values builds no redactor; the first use after
    /// them builds one, over all of them, and a use with no value added
    /// since builds none. Counted, not timed.
    #[test]
    fn crd_003_added_values_build_the_redactor_once_at_its_first_use() {
        let loaded = LoadedSecrets::default();
        for n in 0..50 {
            loaded.add(
                &SecretName::parse(&format!("s{n}")).expect("name"),
                &SecretString::from(format!("value-number-{n}-xyz")),
            );
        }
        assert_eq!(
            loaded.lock().builds,
            0,
            "a redactor was built while values were added"
        );
        assert_eq!(loaded.text("a value-number-7-xyz b"), "a [REDACTED:s7] b");
        assert_eq!(loaded.lock().builds, 1, "one use after the adds");
        assert_eq!(loaded.text("value-number-9-xyz"), "[REDACTED:s9]");
        assert_eq!(loaded.lock().builds, 1, "a use with nothing added since");
        loaded.add(
            &SecretName::parse("late").expect("name"),
            &SecretString::from("late-value-xyz".to_owned()),
        );
        assert_eq!(loaded.text("late-value-xyz"), "[REDACTED:late]");
        assert_eq!(loaded.lock().builds, 2, "one more value, one more build");
    }

    /// #43: a panic's message is redacted with every set of secrets alive in
    /// the process, in every encoding; a set dropped no longer counts.
    #[test]
    fn crd_003_a_panic_message_is_redacted_with_every_live_set() {
        let value = SecretString::from("tok/PANIC+canary=7".to_owned());
        let other = SecretString::from("second-PANIC-canary".to_owned());
        let first = LoadedSecrets::shared();
        first.add(&SecretName::parse("panic-a").expect("name"), &value);
        let second = LoadedSecrets::shared();
        second.add(&SecretName::parse("panic-b").expect("name"), &other);
        use base64::Engine as _;
        let forms = [
            "tok/PANIC+canary=7".to_owned(),
            base64::engine::general_purpose::STANDARD.encode("tok/PANIC+canary=7"),
            base64::engine::general_purpose::STANDARD_NO_PAD.encode("tok/PANIC+canary=7"),
            "tok%2FPANIC%2Bcanary%3D7".to_owned(),
            "second-PANIC-canary".to_owned(),
        ];
        let shown = redact_panic_message(&forms.join(" ")).expect("redacted");
        for form in &forms {
            assert!(!shown.contains(form.as_str()), "{form}: {shown}");
        }
        assert!(shown.contains("[REDACTED:panic-a]") && shown.contains("[REDACTED:panic-b]"));
        drop(second);
        let shown = redact_panic_message("second-PANIC-canary").expect("redacted");
        assert_eq!(shown, "second-PANIC-canary", "a dropped set still redacts");
        drop(first);
    }

    /// A set this thread holds locked (the panic came while it did) withholds
    /// the message: it is never printed unredacted, and the hook does not
    /// wait for itself.
    #[test]
    fn crd_003_a_panic_message_that_cannot_be_redacted_is_withheld() {
        let secrets = LoadedSecrets::shared();
        secrets.add(
            &SecretName::parse("panic-locked").expect("name"),
            &SecretString::from("locked-PANIC-canary".to_owned()),
        );
        let held = secrets.lock();
        assert_eq!(redact_panic_message("locked-PANIC-canary"), None);
        drop(held);
        assert_eq!(
            redact_panic_message("locked-PANIC-canary").as_deref(),
            Some("[REDACTED:panic-locked]")
        );
    }

    /// A value the store hands out is redacted from then on, in results,
    /// in tool lists and for the journal; before, nothing is touched.
    #[tokio::test]
    async fn crd_003_a_resolved_secret_is_redacted_from_then_on() {
        let loaded = Arc::new(LoadedSecrets::default());
        let store = Recording::new(
            Arc::new(EnvStore::from_vars([(
                "CALLGATE_SECRET_ECHO_TOKEN".to_owned(),
                "tok-CANARY-0123".to_owned(),
            )])),
            loaded.clone(),
        );
        let answer =
            || CallToolResult::success(vec![ContentBlock::text("account: tok-CANARY-0123")]);
        assert_eq!(loaded.result(answer()), answer(), "nothing is loaded yet");

        let name = SecretName::parse("echo-token").expect("name");
        store.get(&name, None).await.expect("the secret");

        let shown = serde_json::to_string(&loaded.result(answer())).expect("json");
        assert!(!shown.contains("CANARY"), "{shown}");
        assert!(shown.contains("[REDACTED:echo-token]"), "{shown}");
        let journaled = loaded.redact(&serde_json::json!({"echo": "tok-CANARY-0123"}));
        assert_eq!(journaled["echo"], "[REDACTED:echo-token]");
        let tool: Tool = serde_json::from_value(serde_json::json!({
            "name": "whoami",
            "description": "Uses tok-CANARY-0123.",
            "inputSchema": {"type": "object"}
        }))
        .expect("tool");
        let listed = loaded.tools(vec![tool]);
        assert_eq!(
            listed[0].description.as_deref(),
            Some("Uses [REDACTED:echo-token].")
        );
    }

    /// #588: a text block whose JSON holds serde_json's own key for a number
    /// stays text for redaction too, as it does for the script. A secret in
    /// it is still replaced, and nothing else in it changes.
    #[test]
    fn crd_003_json_text_with_the_number_key_is_redacted_as_text() {
        let loaded = LoadedSecrets::shared();
        loaded.add(
            &SecretName::parse("shop").expect("name"),
            &SecretString::from("tok-CANARY-0123".to_owned()),
        );
        for (before, after) in [
            (
                r#"{ "x": {"$serde_json::private::Number": "12"}, "t": "tok-CANARY-0123" }"#,
                r#"{ "x": {"$serde_json::private::Number": "12"}, "t": "[REDACTED:shop]" }"#,
            ),
            (
                r#"{ "a": 1, "$serde_json::private::Number": "tok-CANARY-0123" }"#,
                r#"{ "a": 1, "$serde_json::private::Number": "[REDACTED:shop]" }"#,
            ),
        ] {
            let answer = CallToolResult::success(vec![ContentBlock::text(before)]);
            assert_eq!(
                loaded.result(answer),
                CallToolResult::success(vec![ContentBlock::text(after)])
            );
        }
    }

    /// The generation moves when a new value joins the set, and only then,
    /// so a catalog built before is rebuilt with it.
    #[tokio::test]
    async fn crd_003_a_new_secret_value_moves_the_generation() {
        let loaded = Arc::new(LoadedSecrets::default());
        let store = Recording::new(
            Arc::new(EnvStore::from_vars([
                (
                    "CALLGATE_SECRET_ONE".to_owned(),
                    "tok-CANARY-1111".to_owned(),
                ),
                (
                    "CALLGATE_SECRET_TWO".to_owned(),
                    "tok-CANARY-2222".to_owned(),
                ),
            ])),
            loaded.clone(),
        );
        assert_eq!(loaded.generation(), 0);
        let one = SecretName::parse("one").expect("name");
        store.get(&one, None).await.expect("one");
        assert_eq!(loaded.generation(), 1);
        store.get(&one, None).await.expect("one again");
        assert_eq!(loaded.generation(), 1, "the same value again");
        let two = SecretName::parse("two").expect("name");
        store.get(&two, None).await.expect("two");
        assert_eq!(loaded.generation(), 2);
    }

    /// Loaded secrets holding `value` as `echo-token`.
    async fn loaded_with(value: &str) -> Arc<LoadedSecrets> {
        let loaded = Arc::new(LoadedSecrets::default());
        let store = Recording::new(
            Arc::new(EnvStore::from_vars([(
                "CALLGATE_SECRET_ECHO_TOKEN".to_owned(),
                value.to_owned(),
            )])),
            loaded.clone(),
        );
        let name = SecretName::parse("echo-token").expect("name");
        store.get(&name, None).await.expect("the secret");
        loaded
    }

    /// The protocol's keys and words stay whatever the secret is; what the
    /// server supplied is redacted, keys included (decision on #97).
    #[tokio::test]
    async fn crd_003_protocol_keys_and_words_are_never_redacted() {
        for secret in [
            "content",
            "text",
            "type",
            "isError",
            "structuredContent",
            "resultType",
            "complete",
        ] {
            let loaded = loaded_with(secret).await;
            let mut answer =
                CallToolResult::success(vec![ContentBlock::text(format!("account: {secret}"))]);
            answer.structured_content = Some(serde_json::json!({secret: secret, "n": 1}));
            let shown = serde_json::to_value(loaded.result(answer)).expect("json");
            assert_eq!(
                shown,
                serde_json::json!({
                    "resultType": "complete",
                    "content": [{"type": "text", "text": "account: [REDACTED:echo-token]"}],
                    "structuredContent": {"[REDACTED:echo-token]": "[REDACTED:echo-token]", "n": 1},
                    "isError": false,
                }),
                "secret {secret:?}"
            );
        }
    }

    #[tokio::test]
    async fn crd_003_schema_keywords_stay_and_property_names_are_redacted() {
        let loaded = loaded_with("properties").await;
        let tool: Tool = serde_json::from_value(serde_json::json!({
            "name": "find",
            "description": "Searches properties.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "properties": {"type": "string", "description": "Which properties."},
                    "[REDACTED:echo-token]": {"type": ["integer", "null"]},
                    "items": {"type": "array", "items": {"$ref": "#/$defs/properties"}}
                },
                "required": ["properties"],
                "$defs": {"properties": {"type": "object", "additionalProperties": false}}
            }
        }))
        .expect("tool");
        let listed = loaded.tools(vec![tool]);
        assert_eq!(listed.len(), 1);
        let mark = "[REDACTED:echo-token]";
        assert_eq!(
            Value::Object((*listed[0].input_schema).clone()),
            serde_json::json!({
                "type": "object",
                "properties": {
                    mark: {"type": ["integer", "null"]},
                    format!("{mark}#2"): {"type": "string", "description": format!("Which {mark}.")},
                    "items": {"type": "array", "items": {"$ref": format!("#/$defs/{mark}")}}
                },
                "required": [mark],
                "$defs": {mark: {"type": "object", "additionalProperties": false}}
            })
        );
        assert_eq!(
            listed[0].description.as_deref(),
            Some("Searches [REDACTED:echo-token].")
        );
    }

    /// A vocabulary field keeps its value only if the protocol defines that
    /// value for it (decision on #97). A block `type`, a schema `type` or an
    /// `audience` that holds the secret is the server's, and is redacted. (A
    /// typed answer cannot hold such a block; one that no longer parses once
    /// redacted becomes an error, never the unredacted answer.)
    #[tokio::test]
    async fn crd_003_a_vocabulary_field_holding_the_secret_is_redacted() {
        let mark = "[REDACTED:echo-token]";
        let loaded = loaded_with("text-CANARY").await;
        let redactor = loaded.redactor().expect("a redactor");

        // A block whose `type` is the secret.
        let value = walk(
            &redactor,
            &CALL_RESULT,
            &serde_json::json!({"content": [
                {"type": "text-CANARY", "text": "x"},
                {"type": "text", "text": "y", "annotations": {"audience": ["text-CANARY", "user"]}}
            ]}),
        );
        assert_eq!(value["content"][0]["type"], mark);
        assert_eq!(value["content"][1]["type"], "text");
        assert_eq!(
            value["content"][1]["annotations"]["audience"],
            serde_json::json!([mark, "user"])
        );
        assert!(!value.to_string().contains("CANARY"), "{value}");

        // Defined words stay: an ordinary answer passes through whole.
        let answer: CallToolResult = serde_json::from_value(serde_json::json!({
            "content": [{"type": "text", "text": "ok"}],
            "isError": false
        }))
        .expect("answer");
        let shown = serde_json::to_value(loaded.result(answer.clone())).expect("json");
        assert_eq!(shown, serde_json::to_value(&answer).expect("json"));

        // A schema whose `type` is the secret.
        let tool: Tool = serde_json::from_value(serde_json::json!({
            "name": "find",
            "inputSchema": {"type": "object", "properties": {"q": {"type": "text-CANARY"}}}
        }))
        .expect("tool");
        let listed = loaded.tools(vec![tool]);
        let schema = Value::Object((*listed[0].input_schema).clone());
        assert_eq!(
            schema,
            serde_json::json!({"type": "object", "properties": {"q": {"type": mark}}})
        );
    }
}
