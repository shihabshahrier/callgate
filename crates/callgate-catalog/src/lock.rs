//! Tool pinning (CON-004; interface.md, "Pinning"; rulings on #224).
//! `callgate.lock`, next to the main config file, pins each tool by the
//! SHA-256 of the canonical JSON (data.md, "Canonical arguments") of its
//! pinned keys ([`PINNED_KEYS`]), as callgate receives them: rmcp's `Tool`,
//! serialized, with an absent or `null` key left out. A tool the lock does
//! not pin, or pins with another hash, is quarantined until an operator
//! accepts it.
//!
//! The file is JSON, pretty-printed with sorted keys, each tool under its
//! `server.tool` name with its `pin` and the pinned definition (`tool`):
//!
//! ```json
//! {
//!   "tools": {
//!     "repo.list_issues": {
//!       "pin": "<64 hex>",
//!       "tool": {"description": "…", "inputSchema": {…}, "name": "list_issues"}
//!     }
//!   },
//!   "version": 1
//! }
//! ```
//!
//! It is parsed strictly: a malformed file, an unknown or duplicate key at
//! any depth, or a pin that does not match its definition is refused, the
//! first three with their line and column.

use std::collections::BTreeMap;
use std::fmt;

use callgate_proto::private_key::{NUMBER_KEY, private_key_place};
use rmcp::model::Tool;
use serde::Deserialize;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// The lock's file name, next to the main config file (ruling 1 on #224).
pub const LOCK_FILE: &str = "callgate.lock";

/// The keys of a tool definition that its pin covers (ruling 5 on #224).
pub const PINNED_KEYS: [&str; 6] = [
    "name",
    "title",
    "description",
    "inputSchema",
    "outputSchema",
    "annotations",
];

/// The lock's format version.
const VERSION: u64 = 1;

/// Most nesting a pinned definition's values may have: a lock is read before
/// anything else and must not exhaust the stack.
const MAX_DEPTH: usize = 128;

/// A tool's pinned keys, as callgate received them.
pub type Definition = Map<String, Value>;

/// What [`Lock::check`] finds for a listed tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pinning {
    /// The lock pins the tool as it is listed.
    Pinned,
    /// The lock pins the tool with other values for these keys, in
    /// [`PINNED_KEYS`] order.
    Changed(Vec<&'static str>),
    /// The lock does not pin the tool.
    New,
}

impl Pinning {
    /// What changed, for an error or a listing that must never quote the
    /// values: "its description changed", "its title and annotations
    /// changed", "it is new"; `None` for a pinned tool.
    pub fn summary(&self) -> Option<String> {
        match self {
            Pinning::Pinned => None,
            Pinning::New => Some("it is new".to_owned()),
            Pinning::Changed(fields) => Some(format!("its {} changed", and_list(fields))),
        }
    }
}

/// `a`, `a and b`, `a, b and c`.
fn and_list(items: &[&str]) -> String {
    match items {
        [] => String::new(),
        [one] => (*one).to_owned(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// A pinned tool: its pin and the definition it is the hash of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pinned {
    /// The lowercase hex SHA-256 of the definition's canonical JSON.
    pub pin: String,
    /// The pinned keys.
    pub tool: Definition,
}

/// `callgate.lock`: each pinned tool by its `server.tool` name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lock {
    tools: BTreeMap<String, Pinned>,
}

// TRU-003 (I6): `Lock::parse` reads a file a person or a merge may have
// edited, so it has a fuzz target (`lock_parse`).
impl callgate_proto::UntrustedParser for Lock {}

/// Why a lock was refused. `line` and `column` (from 1) say where, when the
/// fault has a place in the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockError {
    /// The line of the fault, from 1.
    pub line: Option<usize>,
    /// The column of the fault, from 1.
    pub column: Option<usize>,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for LockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.line, self.column) {
            (Some(line), Some(column)) => {
                write!(f, "line {line}, column {column}: {}", self.message)
            }
            (Some(line), None) => write!(f, "line {line}: {}", self.message),
            _ => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for LockError {}

/// `tool`'s pinned keys, as callgate receives them: rmcp's `Tool`,
/// serialized, with an absent or `null` key left out.
pub fn definition(tool: &Tool) -> Definition {
    let Ok(Value::Object(object)) = serde_json::to_value(tool) else {
        return Definition::new();
    };
    PINNED_KEYS
        .iter()
        .filter_map(|key| {
            object
                .get(*key)
                .filter(|value| !value.is_null())
                .map(|value| ((*key).to_owned(), value.clone()))
        })
        .collect()
}

/// The pin of `definition`: the lowercase hex SHA-256 of its canonical JSON.
pub fn pin(definition: &Definition) -> String {
    let canonical = callgate_gate::canonical_json(&Value::Object(definition.clone()));
    hex(&Sha256::digest(canonical.as_bytes()))
}

/// The lowercase hex SHA-256 of `bytes`: a lock file's hash, as stub
/// headers carry it.
pub fn file_hash(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The keys of `pinned` and `listed` whose values differ, in
/// [`PINNED_KEYS`] order. Values compare as canonical JSON, so key order
/// and whitespace never count.
pub fn changed_keys(pinned: &Definition, listed: &Definition) -> Vec<&'static str> {
    PINNED_KEYS
        .iter()
        .copied()
        .filter(|key| {
            let canonical =
                |definition: &Definition| definition.get(*key).map(callgate_gate::canonical_json);
            canonical(pinned) != canonical(listed)
        })
        .collect()
}

impl Lock {
    /// An empty lock: it pins nothing.
    pub fn new() -> Self {
        Self::default()
    }

    /// The lock in `text`, parsed strictly (module docs).
    pub fn parse(text: &str) -> Result<Lock, LockError> {
        // Before the parse, which can read such an object as another value (#588).
        if let Some(found) = private_key_place(text.as_bytes()) {
            return Err(LockError {
                line: Some(found.line),
                column: Some(found.column),
                message: format!(
                    "a definition has the key `{}`, which serde_json keeps for itself",
                    found.name
                ),
            });
        }
        let file: LockFile = serde_json::from_str(text).map_err(|error| LockError {
            line: (error.line() > 0).then_some(error.line()),
            column: (error.column() > 0).then_some(error.column()),
            message: without_position(&error),
        })?;
        let mut tools = BTreeMap::new();
        for (key, entry) in file.tools.0 {
            let refuse = |message: String| LockError {
                line: None,
                column: None,
                message,
            };
            let Some((server, tool)) = key.split_once('.') else {
                return Err(refuse(format!("`{key}` is not a `server.tool` name")));
            };
            if server.is_empty() || tool.is_empty() {
                return Err(refuse(format!("`{key}` is not a `server.tool` name")));
            }
            if entry.tool.0.get("name").and_then(Value::as_str) != Some(tool) {
                return Err(refuse(format!(
                    "the definition of `{key}` does not have the name `{tool}`"
                )));
            }
            if pin(&entry.tool.0) != entry.pin {
                return Err(refuse(format!(
                    "the pin of `{key}` does not match its definition: was it edited by hand? \
                     Run `callgate tools diff` and `callgate tools accept` instead"
                )));
            }
            tools.insert(
                key,
                Pinned {
                    pin: entry.pin,
                    tool: entry.tool.0,
                },
            );
        }
        Ok(Lock { tools })
    }

    /// The lock as its file holds it: sorted keys, pretty-printed, with a
    /// final newline. [`Lock::parse`] reads it back as it was.
    pub fn text(&self) -> String {
        let tools: Map<String, Value> = self
            .tools
            .iter()
            .map(|(key, pinned)| {
                let mut entry = Map::new();
                entry.insert("pin".to_owned(), Value::String(pinned.pin.clone()));
                entry.insert("tool".to_owned(), Value::Object(pinned.tool.clone()));
                (key.clone(), Value::Object(entry))
            })
            .collect();
        let mut lock = Map::new();
        lock.insert("tools".to_owned(), Value::Object(tools));
        lock.insert("version".to_owned(), Value::from(VERSION));
        let mut text = serde_json::to_string_pretty(&sorted(&Value::Object(lock)))
            .unwrap_or_else(|_| String::from("{}"));
        text.push('\n');
        text
    }

    /// Every pinned tool, by `server.tool` name, sorted.
    pub fn tools(&self) -> &BTreeMap<String, Pinned> {
        &self.tools
    }

    /// The pinned definition of `server.tool`, if any.
    pub fn get(&self, key: &str) -> Option<&Pinned> {
        self.tools.get(key)
    }

    /// Whether `server`'s `tool`, as listed, is pinned, changed or new.
    pub fn check(&self, server: &str, tool: &Tool) -> Pinning {
        let listed = definition(tool);
        match self.tools.get(&format!("{server}.{}", tool.name)) {
            None => Pinning::New,
            Some(pinned) if pinned.pin == pin(&listed) => Pinning::Pinned,
            Some(pinned) => Pinning::Changed(changed_keys(&pinned.tool, &listed)),
        }
    }

    /// Pins `definition` as `key` (`server.tool`), replacing any pin it had.
    pub fn insert(&mut self, key: impl Into<String>, definition: Definition) {
        let pin = pin(&definition);
        self.tools.insert(
            key.into(),
            Pinned {
                pin,
                tool: definition,
            },
        );
    }

    /// Drops the pin of `key`; whether it had one.
    pub fn remove(&mut self, key: &str) -> bool {
        self.tools.remove(key).is_some()
    }
}

/// `value` with every object's keys sorted, whatever order the build's
/// `serde_json` keeps.
fn sorted(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            Value::Object(
                keys.into_iter()
                    .map(|key| (key.clone(), sorted(&map[key])))
                    .collect(),
            )
        }
        Value::Array(items) => Value::Array(items.iter().map(sorted).collect()),
        other => other.clone(),
    }
}

/// serde_json's message without the " at line L column C" it appends,
/// which [`LockError`] says in its own words.
fn without_position(error: &serde_json::Error) -> String {
    let text = error.to_string();
    match text.rfind(" at line ") {
        Some(at) => text[..at].to_owned(),
        None => text,
    }
}

// --- strict parsing ------------------------------------------------------------------------

/// The file: exactly `version` and `tools`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LockFile {
    #[serde(rename = "version", deserialize_with = "version")]
    _version: u64,
    tools: Entries,
}

/// One tool: exactly `pin` and `tool`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    #[serde(deserialize_with = "hex_pin")]
    pin: String,
    tool: StrictDefinition,
}

fn version<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    let version = u64::deserialize(deserializer)?;
    if version == VERSION {
        Ok(version)
    } else {
        Err(de::Error::custom(format!(
            "this callgate reads lock version {VERSION}, not {version}"
        )))
    }
}

fn hex_pin<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let pin = String::deserialize(deserializer)?;
    if pin.len() == 64 && pin.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(pin)
    } else {
        Err(de::Error::custom(
            "a pin is 64 lowercase hexadecimal characters",
        ))
    }
}

/// `tools`: an object, each key once.
struct Entries(BTreeMap<String, Entry>);

impl<'de> Deserialize<'de> for Entries {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct EntriesVisitor;
        impl<'de> Visitor<'de> for EntriesVisitor {
            type Value = Entries;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object of pinned tools")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Entries, A::Error> {
                let mut entries = BTreeMap::new();
                while let Some(key) = map.next_key::<String>()? {
                    if entries.contains_key(&key) {
                        return Err(de::Error::custom(format!("duplicate key `{key}`")));
                    }
                    let entry = map.next_value::<Entry>()?;
                    entries.insert(key, entry);
                }
                Ok(Entries(entries))
            }
        }
        deserializer.deserialize_map(EntriesVisitor)
    }
}

/// `tool`: an object of pinned keys only, each once, whose values are JSON
/// with no duplicate key at any depth.
struct StrictDefinition(Definition);

impl<'de> Deserialize<'de> for StrictDefinition {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct DefinitionVisitor;
        impl<'de> Visitor<'de> for DefinitionVisitor {
            type Value = StrictDefinition;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a tool definition")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<StrictDefinition, A::Error> {
                let mut definition = Definition::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !PINNED_KEYS.contains(&key.as_str()) {
                        return Err(de::Error::custom(format!(
                            "unknown key `{key}` in a tool definition: a pin covers {}",
                            PINNED_KEYS.join(", ")
                        )));
                    }
                    if definition.contains_key(&key) {
                        return Err(de::Error::custom(format!("duplicate key `{key}`")));
                    }
                    let value = map.next_value_seed(StrictValue { depth: 0 })?;
                    if value.is_null() {
                        return Err(de::Error::custom(format!(
                            "`{key}` is null: a definition leaves an absent key out"
                        )));
                    }
                    definition.insert(key, value);
                }
                Ok(StrictDefinition(definition))
            }
        }
        deserializer.deserialize_map(DefinitionVisitor)
    }
}

/// Any JSON value, refusing a duplicate key at any depth and nesting past
/// [`MAX_DEPTH`].
struct StrictValue {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for StrictValue {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictValue {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("a number that is not finite"))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let depth = self.nested::<A::Error>()?;
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(StrictValue { depth })? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let depth = self.nested::<A::Error>()?;
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            // With `arbitrary_precision`, which the workspace's serde_json
            // has, a number comes as a map holding its digits under this key.
            // The file itself has no such key: `Lock::parse` refused it.
            if key == NUMBER_KEY && object.is_empty() {
                let digits = map.next_value::<String>()?;
                let number = serde_json::from_str::<serde_json::Number>(&digits)
                    .map_err(|_| de::Error::custom("a malformed number"))?;
                if map.next_key::<String>()?.is_some() {
                    return Err(de::Error::custom("a malformed number"));
                }
                return Ok(Value::Number(number));
            }
            if object.contains_key(&key) {
                return Err(de::Error::custom(format!("duplicate key `{key}`")));
            }
            let value = map.next_value_seed(StrictValue { depth })?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

impl StrictValue {
    fn nested<E: de::Error>(&self) -> Result<usize, E> {
        if self.depth >= MAX_DEPTH {
            Err(E::custom(format!(
                "a definition nested more than {MAX_DEPTH} deep"
            )))
        } else {
            Ok(self.depth + 1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tool(value: Value) -> Tool {
        serde_json::from_value(value).expect("a tool")
    }

    fn base() -> Value {
        json!({
            "name": "t",
            "description": "The t tool.",
            "inputSchema": {"type": "object", "properties": {
                "a": {"type": "string"}, "b": {"type": "integer"}}},
        })
    }

    fn locked(tools: &[Value]) -> Lock {
        let mut lock = Lock::new();
        for value in tools {
            let tool = tool(value.clone());
            lock.insert(format!("svc.{}", tool.name), definition(&tool));
        }
        lock
    }

    #[test]
    fn con_004_a_lock_reads_back_what_it_writes() {
        let lock = locked(&[base(), {
            let mut u = base();
            u["name"] = json!("u");
            u["annotations"] = json!({"readOnlyHint": true, "title": null});
            u
        }]);
        let text = lock.text();
        assert!(text.ends_with("}\n"), "{text}");
        assert_eq!(Lock::parse(&text).expect("parses"), lock);
        // Numbers of every kind, and a `null` inside a schema, keep their
        // value and their pin.
        let numbers: Value = serde_json::from_str(
            r#"{"name": "n", "inputSchema": {"type": "object", "properties": {"n": {
                "maximum": 10, "minimum": -3, "multipleOf": 1.5, "default": null,
                "big": 18446744073709551616}}}}"#,
        )
        .expect("json");
        let lock = locked(&[numbers]);
        let read = Lock::parse(&lock.text()).expect("parses");
        assert_eq!(read, lock);
        assert!(
            read.text().contains("18446744073709551616"),
            "{}",
            read.text()
        );
        assert_eq!(
            Lock::parse(&Lock::new().text()).expect("parses"),
            Lock::new()
        );
    }

    #[test]
    fn con_004_a_pin_is_the_sha256_of_the_canonical_pinned_keys() {
        let listed = tool(base());
        let definition = definition(&listed);
        assert_eq!(
            definition.keys().map(String::as_str).collect::<Vec<_>>(),
            ["description", "inputSchema", "name"]
        );
        let canonical = callgate_gate::canonical_json(&Value::Object(definition.clone()));
        assert_eq!(pin(&definition), file_hash(canonical.as_bytes()));
        // `_meta` and other keys are outside the pin.
        let mut meta = base();
        meta["_meta"] = json!({"note": 1});
        assert_eq!(super::definition(&tool(meta)), definition);
    }

    #[test]
    fn con_004_check_names_each_changed_key() {
        let lock = locked(&[base()]);
        assert_eq!(lock.check("svc", &tool(base())), Pinning::Pinned);
        let mut reordered = json!({"name": "t", "description": "The t tool.",
            "inputSchema": {"properties": {"b": {"type": "integer"}, "a": {"type": "string"}},
                            "type": "object"}});
        assert_eq!(lock.check("svc", &tool(reordered.clone())), Pinning::Pinned);
        reordered["title"] = json!("T");
        reordered["description"] = json!("Changed.");
        let changed = lock.check("svc", &tool(reordered));
        assert_eq!(changed, Pinning::Changed(vec!["title", "description"]));
        assert_eq!(
            changed.summary().as_deref(),
            Some("its title and description changed")
        );
        let mut renamed = base();
        renamed["name"] = json!("t2");
        assert_eq!(lock.check("svc", &tool(renamed)), Pinning::New);
        assert_eq!(Pinning::New.summary().as_deref(), Some("it is new"));
        assert_eq!(lock.check("other", &tool(base())), Pinning::New);
        assert_eq!(and_list(&["a", "b", "c"]), "a, b and c");
    }

    #[test]
    fn con_004_a_malformed_lock_says_where() {
        let cases: [(&str, usize, &str); 10] = [
            (
                "{\n  \"version\": 1,\n  \"tools\": {\n    oops\n  }\n}\n",
                4,
                "key",
            ),
            (
                "{\n  \"tools\": {},\n  \"version\": 1,\n  \"extra\": true\n}\n",
                4,
                "extra",
            ),
            (
                "{\n  \"tools\": {},\n  \"version\": 1,\n  \"version\": 1\n}\n",
                4,
                "version",
            ),
            // A value's check is placed just after the value.
            ("{\n  \"tools\": {},\n  \"version\": 2\n}\n", 4, "version 1"),
            ("{\n  \"version\": 1\n}\n", 3, "tools"),
            (
                "{\"version\": 1, \"tools\": {\n\"a.t\": {\"pin\": \"x\", \"tool\": {}}}}",
                2,
                "64 lowercase",
            ),
            (
                &format!(
                    "{{\"version\": 1, \"tools\": {{\"a.t\": {{\"pin\": \"{}\", \"tool\": {{}}}},\n\"a.t\": {{}}}}}}",
                    "0".repeat(64)
                ),
                2,
                "duplicate key `a.t`",
            ),
            (
                "{\"version\": 1, \"tools\": {\"a.t\": {\"tool\": {\"name\": \"t\",\n\"_meta\": {}}}}}",
                2,
                "unknown key `_meta`",
            ),
            (
                "{\"version\": 1, \"tools\": {\"a.t\": {\"tool\": {\"inputSchema\": {\"a\": 1,\n\"a\": 2}}}}}",
                2,
                "duplicate key `a`",
            ),
            (
                "{\"version\": 1, \"tools\": {\"a.t\": {\"tool\": {\"title\":\nnull}}}}",
                2,
                "null",
            ),
        ];
        for (text, line, part) in cases {
            let error = Lock::parse(text).expect_err(text);
            assert_eq!(error.line, Some(line), "{text}: {error}");
            assert!(error.to_string().contains(part), "{text}: {error}");
            assert!(
                error
                    .to_string()
                    .starts_with(&format!("line {line}, column"))
            );
        }
    }

    #[test]
    fn con_004_a_pin_that_does_not_match_names_the_tool() {
        let mut lock: Value = serde_json::from_str(&locked(&[base()]).text()).expect("json");
        lock["tools"]["svc.t"]["tool"]["description"] = json!("Edited by hand.");
        let error = Lock::parse(&lock.to_string()).expect_err("a hand edit");
        assert!(error.to_string().contains("`svc.t`"), "{error}");
        assert_eq!(error.line, None);

        let mut misnamed: Value = serde_json::from_str(&locked(&[base()]).text()).expect("json");
        let entry = misnamed["tools"]["svc.t"].take();
        misnamed["tools"]["svc.u"] = entry;
        misnamed["tools"]
            .as_object_mut()
            .expect("tools")
            .remove("svc.t");
        let error = Lock::parse(&misnamed.to_string()).expect_err("a renamed key");
        assert!(error.to_string().contains("`svc.u`"), "{error}");

        let unnamed = json!({"version": 1, "tools": {"svc": {"pin": "0".repeat(64), "tool": {}}}});
        assert!(Lock::parse(&unnamed.to_string()).is_err());
    }

    #[test]
    fn con_004_a_deep_definition_is_refused_not_overflowed() {
        let deep = format!(
            "{{\"version\": 1, \"tools\": {{\"a.t\": {{\"pin\": \"{}\", \"tool\": {{\"inputSchema\": {}{}}}}}}}}}",
            "0".repeat(64),
            "[".repeat(100_000),
            "]".repeat(100_000)
        );
        let error = Lock::parse(&deep).expect_err("too deep");
        assert!(error.line.is_some(), "{error}");
    }

    #[test]
    fn con_004_insert_and_remove_keep_the_pin_in_step() {
        let mut lock = Lock::new();
        let listed = tool(base());
        lock.insert("svc.t", definition(&listed));
        assert_eq!(
            lock.get("svc.t").map(|p| p.pin.clone()),
            Some(pin(&definition(&listed)))
        );
        assert!(lock.remove("svc.t"));
        assert!(!lock.remove("svc.t"));
        assert_eq!(lock, Lock::new());
    }
}
